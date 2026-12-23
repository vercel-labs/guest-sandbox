//! Bounded file read, tar+gzip archive write, and mkdir handlers for SDK sessions.

use super::{
    observe_sdk_provider_result,
    timeouts::{sdk_command_wait_duration, wait_for_sdk_command},
    wire::resolve_sandbox_default_cwd,
    SDK_DEFAULT_CWD,
};
use crate::{
    session::{run_admitted_pinned_session_operation, PinnedSession},
    DaemonError, DaemonState,
};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use flate2::read::GzDecoder;
use guest_sandbox_core::{
    validate_file_path, CreateCommandRequest, FileWrite, ReadFileRequest, SandboxError,
    WriteFilesRequest,
};
use serde::Deserialize;
use serde_json::json;
use std::io::Read;

const SDK_FILE_WRITE_BODY_LIMIT_BYTES: usize = 256 * 1024 * 1024;
pub(crate) const SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
const SDK_FILE_WRITE_MAX_ENTRIES: usize = 4_096;
const SDK_WRITE_CWD_HEADER: &str = "x-cwd";
const SDK_WRITE_DEFAULT_CWD: &str = "/";

#[derive(Deserialize)]
pub(super) struct SdkReadFileRequest {
    path: String,
    #[serde(default)]
    cwd: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct SdkMkdirRequest {
    path: String,
    #[serde(default)]
    cwd: Option<String>,
}

pub(super) async fn sdk_read_file(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    Json(request): Json<SdkReadFileRequest>,
) -> Result<Response, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let resolved_cwd = match request.cwd.as_deref() {
        Some(cwd) => Some(cwd.to_string()),
        None if !request.path.starts_with('/') => {
            Some(resolve_sandbox_default_cwd(&state, pinned.sandbox_id).await?)
        }
        None => None,
    };
    let path = resolve_sdk_read_path(&request.path, resolved_cwd.as_deref())?;
    let response = observe_sdk_provider_result(
        "read_file",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            &state,
            "read file",
            pinned,
            move |state, _sandbox| async move {
                state
                    .provider
                    .read_file(pinned.sandbox_id, ReadFileRequest { path })
                    .await
            },
        )
        .await,
    )?;
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        )],
        response.content,
    )
        .into_response())
}

pub(super) async fn sdk_write_files(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<impl IntoResponse, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let cwd = sdk_write_cwd(&headers)?;
    let files = decode_sdk_file_write_body(body, &cwd).await?;
    let request = WriteFilesRequest { files };
    observe_sdk_provider_result(
        "write_files",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            &state,
            "write files",
            pinned,
            move |state, _sandbox| async move {
                state.provider.write_files(pinned.sandbox_id, request).await
            },
        )
        .await,
    )?;
    Ok(Json(json!({})))
}

pub(super) async fn sdk_mkdir(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    Json(request): Json<SdkMkdirRequest>,
) -> Result<impl IntoResponse, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let resolved_cwd = match request.cwd.as_deref() {
        Some(cwd) => Some(cwd.to_string()),
        None if !request.path.starts_with('/') => {
            Some(resolve_sandbox_default_cwd(&state, pinned.sandbox_id).await?)
        }
        None => None,
    };
    let path = resolve_sdk_read_path(&request.path, resolved_cwd.as_deref())?;
    let command_request = CreateCommandRequest {
        argv: vec![
            "mkdir".to_string(),
            "-p".to_string(),
            "--".to_string(),
            path,
        ],
        detached: true,
        ..CreateCommandRequest::default()
    };
    let command = observe_sdk_provider_result(
        "mkdir",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            &state,
            "mkdir",
            pinned,
            move |state, _sandbox| async move {
                state
                    .provider
                    .create_command(pinned.sandbox_id, command_request)
                    .await
            },
        )
        .await,
    )?;
    let command = if command.exit_code.is_some() {
        command
    } else {
        wait_for_sdk_command(&state, pinned, command.id, sdk_command_wait_duration(None)).await?
    };
    if command.exit_code != Some(0) {
        let stderr = BASE64_STANDARD
            .decode(&command.output.stderr_base64)
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
            .filter(|detail| !detail.is_empty());
        let detail =
            stderr.unwrap_or_else(|| format!("mkdir exited with status {:?}", command.exit_code));
        return Err(SandboxError::invalid_request(detail).into());
    }
    Ok(Json(json!({})))
}

struct CappedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> CappedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0_u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::FileTooLarge,
                    file_write_size_message(),
                )),
            };
        }
        let max_read = usize::try_from(self.remaining).map_or(buf.len(), |rem| buf.len().min(rem));
        let read = self.inner.read(&mut buf[..max_read])?;
        self.remaining = self.remaining.saturating_sub(read as u64);
        Ok(read)
    }
}

fn file_write_size_message() -> String {
    format!("file write archive exceeds uncompressed size limit of {SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES} bytes")
}

fn file_write_read_error(part: &str, error: &std::io::Error) -> SandboxError {
    if error.kind() == std::io::ErrorKind::FileTooLarge {
        SandboxError::invalid_request(file_write_size_message())
    } else {
        SandboxError::invalid_request(format!("failed to read file write {part}: {error}"))
    }
}

async fn decode_sdk_file_write_body(body: Body, cwd: &str) -> Result<Vec<FileWrite>, DaemonError> {
    let bytes = axum::body::to_bytes(body, SDK_FILE_WRITE_BODY_LIMIT_BYTES)
        .await
        .map_err(|error| {
            SandboxError::invalid_request(format!("failed to read file write body: {error}"))
        })?;
    let cwd = cwd.to_string();
    tokio::task::spawn_blocking(move || decode_sdk_file_write_archive(bytes.as_ref(), &cwd))
        .await
        .map_err(|error| {
            SandboxError::provider(format!("file write archive decode task failed: {error}"))
        })?
}

fn decode_sdk_file_write_archive(bytes: &[u8], cwd: &str) -> Result<Vec<FileWrite>, DaemonError> {
    let decoder = CappedReader::new(
        GzDecoder::new(bytes),
        SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES,
    );
    let mut archive = tar::Archive::new(decoder);
    let mut files = Vec::new();
    let mut entry_count = 0_usize;
    let mut uncompressed_size = 0_u64;
    for entry in archive
        .entries()
        .map_err(|error| file_write_read_error("archive", &error))?
    {
        entry_count += 1;
        if entry_count > SDK_FILE_WRITE_MAX_ENTRIES {
            return Err(SandboxError::invalid_request(format!(
                "file write archive exceeds {SDK_FILE_WRITE_MAX_ENTRIES} entries"
            ))
            .into());
        }
        let entry = entry.map_err(|error| file_write_read_error("entry", &error))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = sdk_archive_entry_path(&entry, cwd)?;
        let mode = entry.header().mode().ok();
        let remaining = SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES.saturating_sub(uncompressed_size);
        let mut contents = Vec::new();
        entry
            .take(remaining.saturating_add(1))
            .read_to_end(&mut contents)
            .map_err(|error| file_write_read_error("contents", &error))?;
        if contents.len() as u64 > remaining {
            return Err(SandboxError::invalid_request(file_write_size_message()).into());
        }
        uncompressed_size += contents.len() as u64;
        files.push(FileWrite {
            path,
            contents_base64: BASE64_STANDARD.encode(contents),
            mode,
        });
    }
    Ok(files)
}

fn resolve_sdk_read_path(path: &str, cwd: Option<&str>) -> Result<String, SandboxError> {
    validate_file_path(path)?;
    if let Some(cwd) = cwd {
        validate_sdk_absolute_path(cwd, "cwd")?;
    }
    if path.starts_with('/') {
        return Ok(path.to_string());
    }
    let base = cwd.unwrap_or(SDK_DEFAULT_CWD);
    Ok(format!("{}/{path}", base.trim_end_matches('/')))
}

fn sdk_write_cwd(headers: &HeaderMap) -> Result<String, SandboxError> {
    let Some(value) = headers.get(SDK_WRITE_CWD_HEADER) else {
        return Ok(SDK_WRITE_DEFAULT_CWD.to_string());
    };
    let cwd = value
        .to_str()
        .map_err(|_| SandboxError::invalid_request("x-cwd header must be valid UTF-8"))?;
    validate_sdk_absolute_path(cwd, SDK_WRITE_CWD_HEADER)?;
    Ok(cwd.to_string())
}

fn validate_sdk_absolute_path(path: &str, label: &str) -> Result<(), SandboxError> {
    if !path.starts_with('/') {
        return Err(SandboxError::invalid_request(format!(
            "{label} must be an absolute path: {path}"
        )));
    }
    validate_file_path(path)
}

fn sdk_archive_entry_path<R: Read>(
    entry: &tar::Entry<'_, R>,
    cwd: &str,
) -> Result<String, SandboxError> {
    let path = entry.path().map_err(|error| {
        SandboxError::invalid_request(format!("invalid file write path: {error}"))
    })?;
    let path = path.to_string_lossy().replace('\\', "/");
    validate_file_path(&path).map_err(|error| match error {
        SandboxError::InvalidRequest { ref message }
            if message == "file path must not contain .. segments" =>
        {
            SandboxError::invalid_request(format!(
                "file write path may not contain parent directory segments: {path}"
            ))
        }
        error => error,
    })?;
    if path.starts_with('/') {
        Ok(path)
    } else {
        Ok(format!("{}/{path}", cwd.trim_end_matches('/')))
    }
}
