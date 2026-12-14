//! Guest-agent wire protocol for local sandboxes.
//!
//! Messages are serialized as JSON frames prefixed by a four-byte big-endian
//! length. The same protocol is used by the host-side sandbox provider and the
//! guest-side sandbox agent.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Encodes bytes as standard padded base64 for `content_base64` fields.
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.encode(bytes)
}

/// Checks a `ReadFile` path. Rejects empty paths, NUL bytes, and any `..`
/// segment split on either `/` or `\`.
pub fn validate_read_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("path must not be empty");
    }
    if path.contains('\0') {
        return Err("path must not contain NUL");
    }
    if path.split(['/', '\\']).any(|segment| segment == "..") {
        return Err("path must not contain ..");
    }
    Ok(())
}

/// Maximum accepted frame payload size.
pub const MAX_FRAME_SIZE_BYTES: u32 = 16 * 1024 * 1024;

/// Current guest-agent control protocol version.
///
/// Version 1 adds host-supplied command ids, a boot-scoped instance fence, and
/// same-id replay semantics for `RunCommand`. Version 2 adds optional
/// `RunCommand.timeout_ms`, `ReadFile`, and the file error codes.
/// Version 4 combines persistent file/control operations with public trust bootstrap
/// and explicit output-loss reporting. It does not alias either prior v2 schema.
/// Version 5 adds `FreezeFilesystem` / `ThawFilesystem` (`FIFREEZE`/`FITHAW`)
/// guest root quiescence with an auto-thaw watchdog for live disk forks and snapshots.
/// Version 6 adds `StartPty` / `PtyReady` and binary PTY framing.
/// Version 7 adds `MountShare` / `MountShareOk` for opt-in host virtio-fs mounts.
pub const AGENT_PROTOCOL_VERSION: u16 = 7;

/// Minimum version supporting the combined privileged public-trust contract.
pub const BROKER_TRUST_PROTOCOL_VERSION: u16 = 4;

/// Minimum version supporting `FreezeFilesystem` / `ThawFilesystem` quiescence.
pub const FREEZE_FILESYSTEM_PROTOCOL_VERSION: u16 = 5;

/// Minimum version supporting interactive PTY sessions (`StartPty` / `PtyReady`).
pub const INTERACTIVE_PTY_PROTOCOL_VERSION: u16 = 6;

/// Minimum version supporting opt-in host directory mounts (`MountShare` / `MountShareOk`).
pub const HOST_MOUNTS_PROTOCOL_VERSION: u16 = 7;

/// Maximum binary PTY frame payload size in bytes (excluding the 1-byte opcode).
pub const MAX_PTY_FRAME_PAYLOAD_BYTES: usize = 64 * 1024;

/// Minimum valid PTY dimension (columns or rows).
pub const MIN_PTY_DIMENSION: u16 = 1;

/// Maximum valid PTY dimension (columns or rows).
pub const MAX_PTY_DIMENSION: u16 = 512;

/// Opcode for raw bidirectional PTY data (`0x00`).
pub const PTY_OPCODE_DATA: u8 = 0x00;

/// Opcode for client-to-guest PTY resize (`0x01`: `u16BE cols` + `u16BE rows`).
pub const PTY_OPCODE_RESIZE: u8 = 0x01;

/// Opcode for daemon-to-client PTY ready notification (`0x02`: empty payload).
pub const PTY_OPCODE_READY: u8 = 0x02;

/// Opcode for guest-to-client PTY exit status (`0x03`: `i32BE exit_code`).
pub const PTY_OPCODE_EXIT: u8 = 0x03;

mod base64_serde {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let value = String::deserialize(deserializer)?;
        STANDARD.decode(value).map_err(serde::de::Error::custom)
    }
}

/// Request sent from the host provider to the guest agent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentRequest {
    /// Start a command in the guest.
    RunCommand {
        /// Host-supplied command identifier. Older hosts omit it, in which
        /// case the guest generates an identifier for compatibility.
        #[serde(skip_serializing_if = "Option::is_none")]
        cmd_id: Option<String>,
        /// Guest-agent process identity against which this command was
        /// dispatched. A different process must reject the request.
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_instance_id: Option<String>,
        /// Executable name or path.
        cmd: String,
        /// Command arguments.
        args: Vec<String>,
        /// Optional working directory.
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        /// Optional environment overrides.
        #[serde(skip_serializing_if = "Option::is_none")]
        env: Option<BTreeMap<String, String>>,
        /// Whether the command should continue running after the response.
        /// Omitted means `false`.
        #[serde(skip_serializing_if = "Option::is_none")]
        detached: Option<bool>,
        /// Optional wall-clock limit. On expiry the guest sends SIGTERM to the
        /// process group, then SIGKILL after 500ms, and reports exit code 124.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    /// Fetch command status and output.
    GetCommand {
        /// Agent command identifier.
        cmd_id: String,
        /// Whether to wait for command completion before responding. Omitted
        /// means `false`.
        #[serde(skip_serializing_if = "Option::is_none")]
        wait: Option<bool>,
    },
    /// Kill a running command.
    KillCommand {
        /// Agent command identifier.
        cmd_id: String,
        /// Optional Unix signal number.
        #[serde(skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
    },
    /// Install only the public broker certificate through the privileged control path.
    InstallTrust {
        /// Current boot-scoped agent instance; a different instance rejects the request.
        expected_instance_id: String,
        /// Public PEM certificate. No private key is accepted or transferred.
        ca_certificate_pem: String,
    },
    /// Write files into the guest filesystem.
    WriteFiles {
        /// Files to write.
        files: Vec<AgentFileEntry>,
    },
    /// After `ConnectOk`, the connection becomes a raw TCP proxy.
    Connect {
        /// Guest loopback port to connect to.
        port: u16,
    },
    /// Probe guest-agent readiness.
    Ping,
    /// Flush guest-side filesystem dirty pages before host snapshotting.
    Sync,
    /// Read a regular file from the guest filesystem.
    ReadFile {
        /// Absolute or sandbox-relative path. Must not contain NUL or `..`.
        path: String,
    },
    /// Set the guest wall clock (`CLOCK_REALTIME`) to host UTC, e.g. after VM restore.
    SetClock {
        /// Whole seconds since the Unix epoch (non-negative).
        unix_sec: i64,
        /// Sub-second nanoseconds (`0..1_000_000_000`).
        unix_nsec: u32,
    },
    /// Freeze the guest root filesystem (`FIFREEZE`) for crash-consistent host cloning,
    /// armed with a guest-side auto-thaw watchdog (`timeout_ms`).
    FreezeFilesystem {
        /// Auto-thaw watchdog deadline in milliseconds (clamped by the guest agent).
        timeout_ms: u64,
    },
    /// Thaw a previously frozen guest root filesystem (`FITHAW`).
    ThawFilesystem,
    /// Allocate a Linux PTY, spawn a command (or default login shell), and upgrade
    /// the stream to 4-byte length-prefixed binary PTY frames after `PtyReady`.
    StartPty {
        /// Executable name or path. When `None` or empty, launches the default login shell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cmd: Option<String>,
        /// Command arguments.
        #[serde(default)]
        args: Vec<String>,
        /// Optional working directory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        /// Optional environment overrides.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env: Option<BTreeMap<String, String>>,
        /// Initial terminal columns (`1..=512`).
        cols: u16,
        /// Initial terminal rows (`1..=512`).
        rows: u16,
        /// Optional `TERM` value (defaults to `"xterm-256color"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        term: Option<String>,
    },
    /// Mount a hypervisor-exposed virtio-fs share into the guest filesystem.
    MountShare {
        /// Virtio-fs mount tag exposed by the hypervisor (for example `"mount-0"`).
        tag: String,
        /// Normalized absolute guest mountpoint path (for example `"/mnt/data"`).
        guest_path: String,
        /// Whether to mount the share read-only (`MS_RDONLY`).
        read_only: bool,
    },
}

/// File write entry transported over the guest-agent protocol.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AgentFileEntry {
    /// Absolute or sandbox-relative path understood by the guest agent.
    pub path: String,
    /// File contents. Encoded as base64 in JSON.
    #[serde(with = "base64_serde")]
    pub content: Vec<u8>,
    /// Optional Unix file mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

/// Response sent from the guest agent to the host provider.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentResponse {
    /// Detached command has started.
    CommandStarted {
        /// Agent command identifier.
        cmd_id: String,
    },
    /// Command status and captured output.
    CommandOutput {
        /// Agent command identifier.
        cmd_id: String,
        /// Captured stdout text.
        stdout: String,
        /// Captured stderr text.
        stderr: String,
        /// Process exit code when complete.
        exit_code: Option<i32>,
        /// Whether captured output lost any bytes or a reader failed.
        #[serde(default)]
        output_incomplete: bool,
        /// Whether the command has finished.
        done: bool,
    },
    /// Public broker trust is installed and the system trust store refreshed.
    InstallTrustOk {
        /// Guest path to the installed per-sandbox CA PEM (`NODE_EXTRA_CA_CERTS`).
        /// Older agents omit this field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_path: Option<String>,
        /// Guest path to the combined root + sandbox CA bundle (`SSL_CERT_FILE`,
        /// `REQUESTS_CA_BUNDLE`), present only when a base system or image CA
        /// bundle existed. Older agents omit this field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_path: Option<String>,
    },
    /// Files were written successfully.
    WriteFilesOk,
    /// Command kill request succeeded.
    KillOk,
    /// The connection can transition to raw TCP proxy mode.
    ConnectOk,
    /// Readiness probe succeeded.
    Pong {
        /// Boot-scoped guest-agent process identity. Older agents omit it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<AgentIdentity>,
    },
    /// Guest-side filesystem flush completed.
    SyncOk,
    /// File contents, base64-encoded in JSON.
    ReadFileOk {
        /// Standard padded base64 of the file bytes.
        content_base64: String,
    },
    /// Guest wall clock was updated.
    SetClockOk,
    /// Guest root filesystem is frozen and armed with an auto-thaw watchdog.
    FreezeFilesystemOk,
    /// Guest root filesystem thaw completed.
    ThawFilesystemOk {
        /// `true` if the filesystem was still frozen when the host's thaw RPC arrived;
        /// `false` if the guest's auto-thaw watchdog had already fired (caller must fail closed).
        still_frozen: bool,
    },
    /// PTY was allocated and the child process spawned; stream now switches to binary PTY frames.
    PtyReady,
    /// Host virtio-fs share was mounted into the guest filesystem.
    MountShareOk,
    /// Guest-agent operation failed.
    Error {
        /// Stable error code for host-side classification.
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<AgentErrorCode>,
        /// Human-readable error message.
        message: String,
    },
}

/// Boot-scoped identity for one guest-agent process instance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AgentIdentity {
    /// Random identity generated when the process starts.
    pub instance_id: String,
    /// Guest wall-clock time when the process started.
    pub started_at_unix_ms: u64,
    /// Guest-agent control protocol version. Older agents decode as version
    /// zero and are not eligible for accepted-request replay.
    #[serde(default)]
    pub protocol_version: u16,
}

/// Stable guest-agent error code.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentErrorCode {
    /// The requested command id is unknown to the guest agent.
    CommandNotFound,
    /// The requested command id is already associated with another payload.
    CommandIdConflict,
    /// The guest accepted the command id but lost its execution outcome.
    CommandStateLost,
    /// The command targeted another guest-agent process instance.
    AgentInstanceMismatch,
    /// The requested file does not exist.
    FileNotFound,
    /// The requested file exceeds the read size cap.
    FileTooLarge,
    /// The request is malformed or targets a path the agent refuses to read.
    InvalidRequest,
}

/// Error returned while reading or writing protocol frames.
#[derive(Debug, Error)]
pub enum FrameError {
    /// Underlying IO error.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization error.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// Incoming frame exceeded the accepted size.
    #[error("frame too large: {0} bytes")]
    TooLarge(u32),
}

/// Write one length-prefixed JSON frame.
pub async fn write_frame<W, T>(writer: &mut W, message: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let body = serde_json::to_vec(message)?;
    let len = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(u32::MAX))?;
    if len > MAX_FRAME_SIZE_BYTES {
        return Err(FrameError::TooLarge(len));
    }
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one length-prefixed JSON frame.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, FrameError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0_u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME_SIZE_BYTES {
        return Err(FrameError::TooLarge(len));
    }

    let mut body = vec![0_u8; len as usize];
    reader.read_exact(&mut body).await?;
    Ok(serde_json::from_slice(&body)?)
}

/// Validate PTY `cols` and `rows` dimensions against `1..=512`.
pub fn validate_pty_dimensions(cols: u16, rows: u16) -> Result<(), PtyFrameError> {
    if !(MIN_PTY_DIMENSION..=MAX_PTY_DIMENSION).contains(&cols)
        || !(MIN_PTY_DIMENSION..=MAX_PTY_DIMENSION).contains(&rows)
    {
        return Err(PtyFrameError::InvalidDimensions { cols, rows });
    }
    Ok(())
}

/// Binary PTY frame shared across CLI <-> daemon WebSocket messages and
/// daemon <-> guest-agent 4-byte length-prefixed vsock frames.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PtyFrame {
    /// Bidirectional raw PTY byte chunk (`0x00`, payload up to 64 KiB).
    Data(Vec<u8>),
    /// Client-to-guest terminal resize (`0x01`, `u16BE cols` + `u16BE rows`).
    Resize {
        /// Columns (`1..=512`).
        cols: u16,
        /// Rows (`1..=512`).
        rows: u16,
    },
    /// Daemon-to-client ready signal (`0x02`, empty payload).
    Ready,
    /// Guest-to-client child exit code (`0x03`, `i32BE exit_code`).
    Exit(i32),
}

/// Error returned while decoding, encoding, or framing binary [`PtyFrame`] values.
#[derive(Debug, Error)]
pub enum PtyFrameError {
    /// Underlying IO error.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Frame had zero bytes (missing opcode).
    #[error("empty PTY frame")]
    Empty,
    /// Unrecognized opcode byte.
    #[error("unknown PTY opcode: 0x{0:02x}")]
    UnknownOpcode(u8),
    /// Frame payload exceeded [`MAX_PTY_FRAME_PAYLOAD_BYTES`].
    #[error("PTY frame payload too large: {0} bytes (max {MAX_PTY_FRAME_PAYLOAD_BYTES})")]
    PayloadTooLarge(usize),
    /// Fixed-size opcode carried the wrong payload length.
    #[error(
        "invalid PTY frame length for opcode 0x{opcode:02x}: expected {expected}, got {actual}"
    )]
    InvalidLength {
        /// Opcode byte.
        opcode: u8,
        /// Expected payload length in bytes.
        expected: usize,
        /// Observed payload length in bytes.
        actual: usize,
    },
    /// PTY dimensions outside `1..=512`.
    #[error("invalid PTY dimensions: cols={cols} rows={rows} (must be {MIN_PTY_DIMENSION}..={MAX_PTY_DIMENSION})")]
    InvalidDimensions {
        /// Columns.
        cols: u16,
        /// Rows.
        rows: u16,
    },
}

impl PtyFrame {
    /// Encode this frame into its raw wire bytes (`[opcode, payload...]`),
    /// validating payload length and dimensions.
    pub fn encode(&self) -> Result<Vec<u8>, PtyFrameError> {
        match self {
            Self::Data(bytes) => {
                if bytes.len() > MAX_PTY_FRAME_PAYLOAD_BYTES {
                    return Err(PtyFrameError::PayloadTooLarge(bytes.len()));
                }
                let mut out = Vec::with_capacity(1 + bytes.len());
                out.push(PTY_OPCODE_DATA);
                out.extend_from_slice(bytes);
                Ok(out)
            }
            Self::Resize { cols, rows } => {
                validate_pty_dimensions(*cols, *rows)?;
                let mut out = Vec::with_capacity(5);
                out.push(PTY_OPCODE_RESIZE);
                out.extend_from_slice(&cols.to_be_bytes());
                out.extend_from_slice(&rows.to_be_bytes());
                Ok(out)
            }
            Self::Ready => Ok(vec![PTY_OPCODE_READY]),
            Self::Exit(code) => {
                let mut out = Vec::with_capacity(5);
                out.push(PTY_OPCODE_EXIT);
                out.extend_from_slice(&code.to_be_bytes());
                Ok(out)
            }
        }
    }

    /// Decode raw wire bytes (`[opcode, payload...]`) into a validated [`PtyFrame`].
    pub fn decode(bytes: &[u8]) -> Result<Self, PtyFrameError> {
        let (&opcode, payload) = bytes.split_first().ok_or(PtyFrameError::Empty)?;
        match opcode {
            PTY_OPCODE_DATA => {
                if payload.len() > MAX_PTY_FRAME_PAYLOAD_BYTES {
                    return Err(PtyFrameError::PayloadTooLarge(payload.len()));
                }
                Ok(Self::Data(payload.to_vec()))
            }
            PTY_OPCODE_RESIZE => {
                if payload.len() != 4 {
                    return Err(PtyFrameError::InvalidLength {
                        opcode,
                        expected: 4,
                        actual: payload.len(),
                    });
                }
                let cols = u16::from_be_bytes([payload[0], payload[1]]);
                let rows = u16::from_be_bytes([payload[2], payload[3]]);
                validate_pty_dimensions(cols, rows)?;
                Ok(Self::Resize { cols, rows })
            }
            PTY_OPCODE_READY => {
                if !payload.is_empty() {
                    return Err(PtyFrameError::InvalidLength {
                        opcode,
                        expected: 0,
                        actual: payload.len(),
                    });
                }
                Ok(Self::Ready)
            }
            PTY_OPCODE_EXIT => {
                if payload.len() != 4 {
                    return Err(PtyFrameError::InvalidLength {
                        opcode,
                        expected: 4,
                        actual: payload.len(),
                    });
                }
                let code = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Ok(Self::Exit(code))
            }
            other => Err(PtyFrameError::UnknownOpcode(other)),
        }
    }
}

/// Write one 4-byte big-endian length-prefixed binary [`PtyFrame`].
pub async fn write_pty_frame<W>(writer: &mut W, frame: &PtyFrame) -> Result<(), PtyFrameError>
where
    W: AsyncWrite + Unpin,
{
    let body = frame.encode()?;
    let len = u32::try_from(body.len()).map_err(|_| PtyFrameError::PayloadTooLarge(body.len()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one 4-byte big-endian length-prefixed binary [`PtyFrame`].
///
/// Returns `Ok(None)` on clean EOF before reading the 4-byte length prefix.
pub async fn read_pty_frame<R>(reader: &mut R) -> Result<Option<PtyFrame>, PtyFrameError>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0_u8; 4];
    let mut read_so_far = 0_usize;
    while read_so_far < 4 {
        let n = reader.read(&mut len_buf[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(PtyFrameError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated PTY frame length prefix",
            )));
        }
        read_so_far += n;
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(PtyFrameError::Empty);
    }
    if len > 1 + MAX_PTY_FRAME_PAYLOAD_BYTES {
        return Err(PtyFrameError::PayloadTooLarge(len.saturating_sub(1)));
    }
    let mut body = vec![0_u8; len];
    reader.read_exact(&mut body).await?;
    PtyFrame::decode(&body).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn run_command_frame_round_trips() {
        let request = AgentRequest::RunCommand {
            cmd_id: Some("cmd-1".to_string()),
            expected_instance_id: Some("agent-1".to_string()),
            cmd: "echo".to_string(),
            args: vec!["hello".to_string()],
            cwd: Some("/tmp".to_string()),
            env: None,
            detached: None,
            timeout_ms: None,
        };

        let (client, server) = tokio::io::duplex(4096);
        let (_client_reader, mut client_writer) = tokio::io::split(client);
        let (mut server_reader, _server_writer) = tokio::io::split(server);
        write_frame(&mut client_writer, &request).await.unwrap();
        drop(client_writer);

        let received: AgentRequest = read_frame(&mut server_reader).await.unwrap();
        assert_eq!(received, request);
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({
                "type": "run_command",
                "cmd_id": "cmd-1",
                "expected_instance_id": "agent-1",
                "cmd": "echo",
                "args": ["hello"],
                "cwd": "/tmp",
            })
        );
    }

    #[tokio::test]
    async fn command_output_frame_round_trips() {
        let response = AgentResponse::CommandOutput {
            cmd_id: "cmd-1".to_string(),
            stdout: "out".to_string(),
            stderr: "err".to_string(),
            exit_code: Some(0),
            output_incomplete: false,
            done: true,
        };

        let (client, server) = tokio::io::duplex(4096);
        let (_client_reader, mut client_writer) = tokio::io::split(client);
        let (mut server_reader, _server_writer) = tokio::io::split(server);
        write_frame(&mut client_writer, &response).await.unwrap();
        drop(client_writer);

        let received: AgentResponse = read_frame(&mut server_reader).await.unwrap();
        assert_eq!(received, response);
    }

    #[test]
    fn command_state_lost_error_code_round_trips() {
        let response = AgentResponse::Error {
            code: Some(AgentErrorCode::CommandStateLost),
            message: "command start state was lost".to_string(),
        };
        let encoded = serde_json::to_value(&response).unwrap();

        assert_eq!(
            encoded,
            json!({
                "type": "error",
                "code": "command_state_lost",
                "message": "command start state was lost",
            })
        );
        assert_eq!(
            serde_json::from_value::<AgentResponse>(encoded).unwrap(),
            response
        );
    }

    #[test]
    fn pong_decodes_legacy_and_identity_frames() {
        let legacy = serde_json::from_str::<AgentResponse>(r#"{"type":"pong"}"#).unwrap();
        assert_eq!(legacy, AgentResponse::Pong { identity: None });

        let legacy_identity = serde_json::from_str::<AgentResponse>(
            r#"{"type":"pong","identity":{"instance_id":"legacy","started_at_unix_ms":1}}"#,
        )
        .unwrap();
        assert!(matches!(
            legacy_identity,
            AgentResponse::Pong {
                identity: Some(AgentIdentity {
                    protocol_version: 0,
                    ..
                })
            }
        ));

        let identity = AgentIdentity {
            instance_id: "agent-1".to_string(),
            started_at_unix_ms: 42,
            protocol_version: AGENT_PROTOCOL_VERSION,
        };
        let encoded = serde_json::to_string(&AgentResponse::Pong {
            identity: Some(identity.clone()),
        })
        .unwrap();
        assert_eq!(
            serde_json::from_str::<AgentResponse>(&encoded).unwrap(),
            AgentResponse::Pong {
                identity: Some(identity)
            }
        );
    }

    #[test]
    fn write_files_payload_uses_base64_json() {
        let request = AgentRequest::WriteFiles {
            files: vec![AgentFileEntry {
                path: "/tmp/hello.txt".to_string(),
                content: b"hello world".to_vec(),
                mode: Some(0o644),
            }],
        };

        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({
                "type": "write_files",
                "files": [{
                    "path": "/tmp/hello.txt",
                    "content": "aGVsbG8gd29ybGQ=",
                    "mode": 420,
                }]
            })
        );
    }

    #[tokio::test]
    async fn ping_connect_kill_and_sync_messages_round_trip() {
        let messages = [
            AgentRequest::Ping,
            AgentRequest::Connect { port: 3000 },
            AgentRequest::KillCommand {
                cmd_id: "cmd-1".to_string(),
                signal: Some(15),
            },
            AgentRequest::Sync,
        ];

        for message in messages {
            let (client, server) = tokio::io::duplex(4096);
            let (_client_reader, mut client_writer) = tokio::io::split(client);
            let (mut server_reader, _server_writer) = tokio::io::split(server);
            write_frame(&mut client_writer, &message).await.unwrap();
            drop(client_writer);

            let received: AgentRequest = read_frame(&mut server_reader).await.unwrap();
            assert_eq!(received, message);
        }
    }

    #[tokio::test]
    async fn frame_too_large_is_rejected() {
        let (client, server) = tokio::io::duplex(4096);
        let (_client_reader, mut client_writer) = tokio::io::split(client);
        let (mut server_reader, _server_writer) = tokio::io::split(server);

        client_writer
            .write_all(&(MAX_FRAME_SIZE_BYTES + 1).to_be_bytes())
            .await
            .unwrap();
        drop(client_writer);

        let result: Result<AgentRequest, FrameError> = read_frame(&mut server_reader).await;
        assert!(
            matches!(result, Err(FrameError::TooLarge(size)) if size == MAX_FRAME_SIZE_BYTES + 1)
        );
    }

    #[tokio::test]
    async fn write_frame_rejects_payload_over_max_size() {
        let payload = "x".repeat(MAX_FRAME_SIZE_BYTES as usize);
        let mut writer = tokio::io::sink();

        let result = write_frame(&mut writer, &payload).await;

        assert!(matches!(result, Err(FrameError::TooLarge(size)) if size > MAX_FRAME_SIZE_BYTES));
    }

    #[test]
    fn optional_request_fields_omit_empty_defaults() {
        let run = AgentRequest::RunCommand {
            cmd_id: None,
            expected_instance_id: None,
            cmd: "true".to_string(),
            args: Vec::new(),
            cwd: None,
            env: None,
            detached: None,
            timeout_ms: None,
        };
        let get = AgentRequest::GetCommand {
            cmd_id: "cmd-1".to_string(),
            wait: None,
        };

        assert_eq!(
            serde_json::to_value(run).unwrap(),
            json!({
                "type": "run_command",
                "cmd": "true",
                "args": [],
            })
        );
        assert_eq!(
            serde_json::to_value(get).unwrap(),
            json!({
                "type": "get_command",
                "cmd_id": "cmd-1",
            })
        );
    }

    #[test]
    fn run_command_timeout_is_optional_and_absent_from_v1_frames() {
        let legacy = serde_json::from_str::<AgentRequest>(
            r#"{"type":"run_command","cmd":"true","args":[]}"#,
        )
        .unwrap();
        assert!(matches!(
            legacy,
            AgentRequest::RunCommand {
                timeout_ms: None,
                ..
            }
        ));

        let timed = AgentRequest::RunCommand {
            cmd_id: None,
            expected_instance_id: None,
            cmd: "sleep".to_string(),
            args: vec!["5".to_string()],
            cwd: None,
            env: None,
            detached: None,
            timeout_ms: Some(250),
        };
        assert_eq!(
            serde_json::to_value(timed).unwrap(),
            json!({
                "type": "run_command",
                "cmd": "sleep",
                "args": ["5"],
                "timeout_ms": 250,
            })
        );
    }

    #[test]
    fn read_file_wire_shapes_are_stable() {
        assert_eq!(
            serde_json::to_value(AgentRequest::ReadFile {
                path: "/a.txt".to_string(),
            })
            .unwrap(),
            json!({"type": "read_file", "path": "/a.txt"})
        );
        assert_eq!(
            serde_json::to_value(AgentResponse::ReadFileOk {
                content_base64: encode_base64(b"hi"),
            })
            .unwrap(),
            json!({"type": "read_file_ok", "content_base64": "aGk="})
        );
        assert_eq!(
            serde_json::to_value(AgentErrorCode::FileTooLarge).unwrap(),
            json!("file_too_large")
        );
    }

    #[test]
    fn validate_read_path_rejects_traversal_and_nul() {
        for invalid in ["", "a\0b", "../x", "a/../b", "..\\escape", "a\\..\\b", ".."] {
            assert!(validate_read_path(invalid).is_err(), "{invalid:?}");
        }
        for valid in ["/tmp/ok.txt", "dir/..x", "relative/file"] {
            assert!(validate_read_path(valid).is_ok(), "{valid:?}");
        }
    }

    #[tokio::test]
    async fn set_clock_wire_shapes_and_frame_round_trip() {
        let request = AgentRequest::SetClock {
            unix_sec: 1_765_000_000,
            unix_nsec: 123_456_789,
        };
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({
                "type": "set_clock",
                "unix_sec": 1_765_000_000_i64,
                "unix_nsec": 123_456_789_u32,
            })
        );
        assert_eq!(
            serde_json::to_value(AgentResponse::SetClockOk).unwrap(),
            json!({"type": "set_clock_ok"})
        );

        let (client, server) = tokio::io::duplex(4096);
        let (mut client_reader, mut client_writer) = tokio::io::split(client);
        let (mut server_reader, mut server_writer) = tokio::io::split(server);

        write_frame(&mut client_writer, &request).await.unwrap();
        let received_request: AgentRequest = read_frame(&mut server_reader).await.unwrap();
        assert_eq!(received_request, request);

        write_frame(&mut server_writer, &AgentResponse::SetClockOk)
            .await
            .unwrap();
        let received_response: AgentResponse = read_frame(&mut client_reader).await.unwrap();
        assert_eq!(received_response, AgentResponse::SetClockOk);
    }

    #[test]
    fn install_trust_ok_decodes_legacy_and_guarded_paths() {
        let legacy =
            serde_json::from_str::<AgentResponse>(r#"{"type":"install_trust_ok"}"#).unwrap();
        assert_eq!(
            legacy,
            AgentResponse::InstallTrustOk {
                ca_path: None,
                bundle_path: None,
            }
        );

        let ca_only = AgentResponse::InstallTrustOk {
            ca_path: Some("/run/guest-sandbox/ca.pem".to_string()),
            bundle_path: None,
        };
        let encoded_ca_only = serde_json::to_value(&ca_only).unwrap();
        assert_eq!(
            encoded_ca_only,
            json!({
                "type": "install_trust_ok",
                "ca_path": "/run/guest-sandbox/ca.pem",
            })
        );
        assert_eq!(
            serde_json::from_value::<AgentResponse>(encoded_ca_only).unwrap(),
            ca_only
        );

        let with_bundle = AgentResponse::InstallTrustOk {
            ca_path: Some("/run/guest-sandbox/ca.pem".to_string()),
            bundle_path: Some("/run/guest-sandbox/ca-bundle.pem".to_string()),
        };
        let encoded_with_bundle = serde_json::to_value(&with_bundle).unwrap();
        assert_eq!(
            encoded_with_bundle,
            json!({
                "type": "install_trust_ok",
                "ca_path": "/run/guest-sandbox/ca.pem",
                "bundle_path": "/run/guest-sandbox/ca-bundle.pem",
            })
        );
        assert_eq!(
            serde_json::from_value::<AgentResponse>(encoded_with_bundle).unwrap(),
            with_bundle
        );
    }

    #[tokio::test]
    async fn start_pty_and_pty_ready_wire_shapes_round_trip() {
        let request = AgentRequest::StartPty {
            cmd: Some("/bin/sh".to_string()),
            args: vec!["-l".to_string()],
            cwd: Some("/vercel/sandbox".to_string()),
            env: Some(BTreeMap::from([("FOO".to_string(), "bar".to_string())])),
            cols: 120,
            rows: 40,
            term: Some("xterm-256color".to_string()),
        };
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({
                "type": "start_pty",
                "cmd": "/bin/sh",
                "args": ["-l"],
                "cwd": "/vercel/sandbox",
                "env": {"FOO": "bar"},
                "cols": 120,
                "rows": 40,
                "term": "xterm-256color",
            })
        );
        assert_eq!(
            serde_json::to_value(AgentResponse::PtyReady).unwrap(),
            json!({"type": "pty_ready"})
        );

        let default_shell = AgentRequest::StartPty {
            cmd: None,
            args: Vec::new(),
            cwd: None,
            env: None,
            cols: 80,
            rows: 24,
            term: None,
        };
        assert_eq!(
            serde_json::to_value(&default_shell).unwrap(),
            json!({
                "type": "start_pty",
                "args": [],
                "cols": 80,
                "rows": 24,
            })
        );

        let (client, server) = tokio::io::duplex(4096);
        let (mut client_reader, mut client_writer) = tokio::io::split(client);
        let (mut server_reader, mut server_writer) = tokio::io::split(server);

        write_frame(&mut client_writer, &request).await.unwrap();
        let received: AgentRequest = read_frame(&mut server_reader).await.unwrap();
        assert_eq!(received, request);

        write_frame(&mut server_writer, &AgentResponse::PtyReady)
            .await
            .unwrap();
        let response: AgentResponse = read_frame(&mut client_reader).await.unwrap();
        assert_eq!(response, AgentResponse::PtyReady);
    }

    #[tokio::test]
    async fn pty_frames_encode_decode_and_stream_round_trip() {
        let frames = [
            PtyFrame::Data(b"hello pty\r\n".to_vec()),
            PtyFrame::Data(Vec::new()),
            PtyFrame::Resize {
                cols: 120,
                rows: 40,
            },
            PtyFrame::Ready,
            PtyFrame::Exit(0),
            PtyFrame::Exit(130),
            PtyFrame::Exit(-1),
        ];

        let (mut client, mut server) = tokio::io::duplex(8192);

        for frame in &frames {
            write_pty_frame(&mut client, frame).await.unwrap();
        }
        drop(client);

        for expected in &frames {
            let observed = read_pty_frame(&mut server).await.unwrap().unwrap();
            assert_eq!(&observed, expected);
        }
        assert_eq!(read_pty_frame(&mut server).await.unwrap(), None);
    }

    #[test]
    fn pty_frame_validation_rejects_malformed_inputs() {
        assert!(matches!(PtyFrame::decode(&[]), Err(PtyFrameError::Empty)));
        assert!(matches!(
            PtyFrame::decode(&[0x04]),
            Err(PtyFrameError::UnknownOpcode(0x04))
        ));
        assert!(matches!(
            PtyFrame::decode(&[PTY_OPCODE_RESIZE, 0, 80]),
            Err(PtyFrameError::InvalidLength {
                opcode: PTY_OPCODE_RESIZE,
                expected: 4,
                actual: 2,
            })
        ));
        assert!(matches!(
            PtyFrame::decode(&[PTY_OPCODE_RESIZE, 0, 0, 0, 24]),
            Err(PtyFrameError::InvalidDimensions { cols: 0, rows: 24 })
        ));
        assert!(matches!(
            PtyFrame::decode(&[PTY_OPCODE_RESIZE, 0x02, 0x01, 0, 24]),
            Err(PtyFrameError::InvalidDimensions {
                cols: 513,
                rows: 24
            })
        ));
        assert!(matches!(
            PtyFrame::decode(&[PTY_OPCODE_READY, 0x00]),
            Err(PtyFrameError::InvalidLength {
                opcode: PTY_OPCODE_READY,
                expected: 0,
                actual: 1,
            })
        ));
        assert!(matches!(
            PtyFrame::decode(&[PTY_OPCODE_EXIT, 0, 0]),
            Err(PtyFrameError::InvalidLength {
                opcode: PTY_OPCODE_EXIT,
                expected: 4,
                actual: 2,
            })
        ));
        let mut oversized = vec![PTY_OPCODE_DATA];
        oversized.resize(1 + MAX_PTY_FRAME_PAYLOAD_BYTES + 1, b'x');
        assert!(matches!(
            PtyFrame::decode(&oversized),
            Err(PtyFrameError::PayloadTooLarge(n)) if n == MAX_PTY_FRAME_PAYLOAD_BYTES + 1
        ));
        assert!(matches!(
            PtyFrame::Data(vec![b'a'; MAX_PTY_FRAME_PAYLOAD_BYTES + 1]).encode(),
            Err(PtyFrameError::PayloadTooLarge(_))
        ));
        assert!(matches!(
            PtyFrame::Resize { cols: 0, rows: 24 }.encode(),
            Err(PtyFrameError::InvalidDimensions { cols: 0, rows: 24 })
        ));
    }

    #[tokio::test]
    async fn mount_share_request_and_response_round_trip() {
        assert_eq!(HOST_MOUNTS_PROTOCOL_VERSION, 7);
        const { assert!(AGENT_PROTOCOL_VERSION >= HOST_MOUNTS_PROTOCOL_VERSION) };

        let request = AgentRequest::MountShare {
            tag: "mount-0".to_string(),
            guest_path: "/mnt/data".to_string(),
            read_only: true,
        };
        let (client, server) = tokio::io::duplex(4096);
        let (mut client_reader, mut client_writer) = tokio::io::split(client);
        let (mut server_reader, mut server_writer) = tokio::io::split(server);

        write_frame(&mut client_writer, &request).await.unwrap();
        let received: AgentRequest = read_frame(&mut server_reader).await.unwrap();
        assert_eq!(received, request);
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({
                "type": "mount_share",
                "tag": "mount-0",
                "guest_path": "/mnt/data",
                "read_only": true,
            })
        );

        let response = AgentResponse::MountShareOk;
        write_frame(&mut server_writer, &response).await.unwrap();
        let received_response: AgentResponse = read_frame(&mut client_reader).await.unwrap();
        assert_eq!(received_response, response);
        assert_eq!(
            serde_json::to_value(&response).unwrap(),
            json!({ "type": "mount_share_ok" })
        );
    }
}
