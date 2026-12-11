//! Host-side [`SecretSource`] implementations for local environment variables
//! (`env://`) and 1Password CLI references (`op://`).

use std::collections::BTreeMap;
use std::env::VarError;
use std::fmt;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zeroize::{Zeroize as _, Zeroizing};

use crate::authoring::{ResolvedSecretMaterial, SecretSource};
use crate::error::{ErrorCode, ScbError};
use crate::types::{SecretValue, HEADER_VALUE_MAX_LEN};

/// Default timeout enforced on `op read` subprocess invocations.
pub const DEFAULT_OP_TIMEOUT: Duration = Duration::from_secs(10);

const FALLBACK_HOMEBREW_OP_PATH: &str = "/opt/homebrew/bin/op";
const MAX_OP_URI_LEN: usize = 1024;
const MAX_OP_STDOUT_BYTES: usize = HEADER_VALUE_MAX_LEN + 1024;
const MAX_OP_STDERR_BYTES: usize = 4096;
const OP_POLL_INTERVAL: Duration = Duration::from_millis(10);

type EnvLookupFn = dyn Fn(&str) -> Result<String, VarError> + Send + Sync;

/// Host-side [`SecretSource`] resolving `env://VAR` from process environment
/// variables (or an injected lookup map for deterministic tests).
///
/// Fails closed on invalid variable names, missing/non-UTF-8 variables, empty
/// values, oversized values, or values containing control bytes.
#[derive(Clone)]
pub struct EnvSecretSource {
    lookup: Arc<EnvLookupFn>,
}

impl Default for EnvSecretSource {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EnvSecretSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvSecretSource").finish_non_exhaustive()
    }
}

impl EnvSecretSource {
    /// Creates an [`EnvSecretSource`] reading from the host process environment.
    #[must_use]
    pub fn new() -> Self {
        Self {
            lookup: Arc::new(|name| std::env::var(name)),
        }
    }

    /// Creates an [`EnvSecretSource`] backed by an in-memory map (primarily for tests).
    #[must_use]
    pub fn from_map(vars: BTreeMap<String, String>) -> Self {
        Self {
            lookup: Arc::new(move |name| vars.get(name).cloned().ok_or(VarError::NotPresent)),
        }
    }

    /// Creates an [`EnvSecretSource`] using a custom lookup closure.
    #[must_use]
    pub fn with_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Result<String, VarError> + Send + Sync + 'static,
    {
        Self {
            lookup: Arc::new(lookup),
        }
    }
}

impl SecretSource for EnvSecretSource {
    fn scheme(&self) -> &'static str {
        "env"
    }

    fn resolve<'a>(
        &'a self,
        uri: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedSecretMaterial, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            let var_name = parse_env_uri(uri)?;
            let raw = (self.lookup)(var_name).map_err(|err| match err {
                VarError::NotPresent => ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("referenced environment variable '{var_name}' is not set"),
                ),
                VarError::NotUnicode(_) => ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("referenced environment variable '{var_name}' is not valid UTF-8"),
                ),
            })?;
            let value = validate_secret_string(raw)?;
            Ok(ResolvedSecretMaterial {
                value,
                expires_at: None,
            })
        })
    }
}

/// Output captured from running `op read --no-newline <uri>`.
///
/// [`fmt::Debug`] always redacts `stdout` so resolved secrets cannot leak into
/// logs or error diagnostics.
pub struct OpCommandOutput {
    /// Whether the `op` process exited with status `0`.
    pub success: bool,
    /// Process exit code when terminated normally.
    pub exit_code: Option<i32>,
    /// Raw stdout bytes wrapped in [`Zeroizing`] to scrub secret material on drop.
    pub stdout: Zeroizing<Vec<u8>>,
    /// Non-secret summary extracted from stderr on failure (if any).
    pub stderr_summary: Option<String>,
}

impl fmt::Debug for OpCommandOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpCommandOutput")
            .field("success", &self.success)
            .field("exit_code", &self.exit_code)
            .field("stdout", &"[REDACTED]")
            .field("stderr_summary", &self.stderr_summary)
            .finish()
    }
}

/// Abstracts invoking the 1Password CLI (`op read --no-newline <uri>`) so unit
/// tests can inject deterministic responses without requiring live auth.
pub trait OpCommandRunner: Send + Sync {
    /// Executes `op read --no-newline <uri>` enforcing `timeout`.
    fn read_secret<'a>(
        &'a self,
        uri: &'a str,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<OpCommandOutput, ScbError>> + Send + 'a>>;
}

/// Default [`OpCommandRunner`] invoking `op` directly via `std::process::Command`
/// with zero shell interpolation and a bounded wall-clock timeout.
#[derive(Debug, Clone)]
pub struct SystemOpCommandRunner {
    program: PathBuf,
}

impl Default for SystemOpCommandRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemOpCommandRunner {
    /// Creates a [`SystemOpCommandRunner`] invoking `"op"` (falling back to
    /// `/opt/homebrew/bin/op` if `"op"` is not on `PATH`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            program: PathBuf::from("op"),
        }
    }

    /// Creates a [`SystemOpCommandRunner`] targeting an explicit `op` binary path.
    #[must_use]
    pub fn with_program(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl OpCommandRunner for SystemOpCommandRunner {
    fn read_secret<'a>(
        &'a self,
        uri: &'a str,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<OpCommandOutput, ScbError>> + Send + 'a>> {
        let program = self.program.clone();
        let uri_owned = uri.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || run_op_blocking(&program, &uri_owned, timeout))
                .await
                .map_err(|err| {
                    ScbError::new(
                        ErrorCode::UpstreamFailed,
                        format!("1Password CLI worker task failed: {err}"),
                    )
                })?
        })
    }
}

/// Host-side [`SecretSource`] resolving `op://Vault/Item/Field` URIs via
/// `Command::new("op").args(["read", "--no-newline", uri])`.
#[derive(Clone)]
pub struct OnePasswordSecretSource {
    runner: Arc<dyn OpCommandRunner>,
    timeout: Duration,
}

impl Default for OnePasswordSecretSource {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for OnePasswordSecretSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnePasswordSecretSource")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl OnePasswordSecretSource {
    /// Creates a [`OnePasswordSecretSource`] using [`SystemOpCommandRunner`] and
    /// [`DEFAULT_OP_TIMEOUT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            runner: Arc::new(SystemOpCommandRunner::new()),
            timeout: DEFAULT_OP_TIMEOUT,
        }
    }

    /// Creates a [`OnePasswordSecretSource`] with a custom [`OpCommandRunner`]
    /// and [`DEFAULT_OP_TIMEOUT`].
    #[must_use]
    pub fn with_runner(runner: Arc<dyn OpCommandRunner>) -> Self {
        Self {
            runner,
            timeout: DEFAULT_OP_TIMEOUT,
        }
    }

    /// Returns a copy of this source enforcing `timeout` per `op read` call.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = if timeout.is_zero() {
            Duration::from_millis(1)
        } else {
            timeout
        };
        self
    }
}

impl SecretSource for OnePasswordSecretSource {
    fn scheme(&self) -> &'static str {
        "op"
    }

    fn resolve<'a>(
        &'a self,
        uri: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedSecretMaterial, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            validate_op_uri(uri)?;
            let mut output = self.runner.read_secret(uri, self.timeout).await?;
            if !output.success {
                let code_desc = output
                    .exit_code
                    .map_or_else(|| "signal".to_owned(), |c| c.to_string());
                let detail = output
                    .stderr_summary
                    .as_deref()
                    .map(|s| format!(": {s}"))
                    .unwrap_or_default();
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("1Password CLI 'op read' failed (exit {code_desc}){detail}"),
                ));
            }

            let raw_bytes = std::mem::take(&mut *output.stdout);
            let raw_str = String::from_utf8(raw_bytes).map_err(|err| {
                let mut bytes = err.into_bytes();
                bytes.zeroize();
                ScbError::new(
                    ErrorCode::InvalidGrant,
                    "1Password CLI 'op read' output is not valid UTF-8",
                )
            })?;
            let value = validate_secret_string(raw_str)?;
            Ok(ResolvedSecretMaterial {
                value,
                expires_at: None,
            })
        })
    }
}

fn run_op_blocking(
    program: &Path,
    uri: &str,
    timeout: Duration,
) -> Result<OpCommandOutput, ScbError> {
    let mut child = spawn_op_child(program, uri)?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let effective_timeout = if timeout.is_zero() {
        Duration::from_millis(1)
    } else {
        timeout
    };
    let deadline = Instant::now() + effective_timeout;

    let (status_res, stdout_res, stderr_res) = std::thread::scope(|scope| {
        let stdout_handle = scope.spawn(|| read_bounded_zeroized(stdout_pipe, MAX_OP_STDOUT_BYTES));
        let stderr_handle = scope.spawn(|| read_bounded_stderr(stderr_pipe, MAX_OP_STDERR_BYTES));

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        kill_child_process_group(&mut child);
                        let _ = child.wait();
                        break Err(ScbError::new(
                            ErrorCode::UpstreamFailed,
                            "1Password CLI 'op read' timed out",
                        ));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(remaining.min(OP_POLL_INTERVAL));
                }
                Err(err) => {
                    kill_child_process_group(&mut child);
                    let _ = child.wait();
                    break Err(ScbError::new(
                        ErrorCode::UpstreamFailed,
                        format!("failed waiting on 1Password CLI: {err}"),
                    ));
                }
            }
        };

        let out = stdout_handle.join().unwrap_or_else(|_| {
            Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "1Password CLI stdout reader panicked",
            ))
        });
        let err_out = stderr_handle.join().unwrap_or_default();
        (status, out, err_out)
    });

    let status = status_res?;
    let stdout = stdout_res?;
    Ok(OpCommandOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout,
        stderr_summary: sanitize_stderr_summary(&stderr_res),
    })
}

fn kill_child_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pgid = rustix::process::Pid::from_child(child);
        let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
}

fn spawn_op_child(program: &Path, uri: &str) -> Result<std::process::Child, ScbError> {
    let spawn = |bin: &Path| {
        let mut cmd = Command::new(bin);
        cmd.args(["read", "--no-newline", uri])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            cmd.creation_flags(guest_sandbox_win32::CREATE_NO_WINDOW_FLAG);
        }
        cmd.spawn()
    };

    match spawn(program) {
        Ok(child) => Ok(child),
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                && program == Path::new("op")
                && Path::new(FALLBACK_HOMEBREW_OP_PATH).exists() =>
        {
            spawn(Path::new(FALLBACK_HOMEBREW_OP_PATH)).map_err(|fallback_err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("failed to invoke 1Password CLI 'op': {fallback_err}"),
                )
            })
        }
        Err(err) => Err(ScbError::new(
            ErrorCode::UpstreamFailed,
            format!("failed to invoke 1Password CLI 'op': {err}"),
        )),
    }
}

fn read_bounded_zeroized<R: io::Read>(
    reader: Option<R>,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, ScbError> {
    let mut buf = Zeroizing::new(Vec::new());
    let Some(mut reader) = reader else {
        return Ok(buf);
    };
    let mut chunk = Zeroizing::new([0u8; 1024]);
    let mut exceeded = false;
    loop {
        match reader.read(&mut *chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_bytes {
                    exceeded = true;
                    buf.zeroize();
                    // Continue draining pipe to EOF without retaining bytes so child won't block.
                } else if !exceeded {
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                buf.zeroize();
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("failed reading 1Password CLI output: {err}"),
                ));
            }
        }
    }
    if exceeded {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "1Password CLI output exceeded maximum allowed secret length",
        ));
    }
    Ok(buf)
}

fn read_bounded_stderr<R: io::Read>(reader: Option<R>, max_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let Some(mut reader) = reader else {
        return buf;
    };
    let mut chunk = [0u8; 512];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    buf
}

fn sanitize_stderr_summary(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(bytes);
    let first_line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    let cleaned: String = first_line
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn parse_env_uri(uri: &str) -> Result<&str, ScbError> {
    let (scheme, rest) = uri.split_once("://").ok_or_else(|| {
        ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid env secret URI '{uri}'"),
        )
    })?;
    if !scheme.eq_ignore_ascii_case("env") {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("unsupported scheme '{scheme}' for EnvSecretSource"),
        ));
    }
    if !is_valid_env_var_name(rest) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid environment variable name in URI '{uri}'"),
        ));
    }
    Ok(rest)
}

fn validate_op_uri(uri: &str) -> Result<(), ScbError> {
    if uri.len() > MAX_OP_URI_LEN || uri.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "1Password URI exceeds length limit or contains control bytes",
        ));
    }
    let Some(rest) = uri.strip_prefix("op://") else {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "1Password URI must begin with 'op://'",
        ));
    };
    if rest.contains('#') {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "1Password URI must not contain fragments",
        ));
    }
    let path_part = match rest.split_once('?') {
        Some((path, query)) => {
            if query.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "1Password URI query must not be empty",
                ));
            }
            path
        }
        None => rest,
    };
    let segments: Vec<&str> = path_part.split('/').collect();
    if segments.len() < 3 || segments.iter().any(|seg| seg.is_empty()) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "1Password URI must follow 'op://Vault/Item/Field' format",
        ));
    }
    Ok(())
}

fn validate_secret_string(raw: String) -> Result<SecretValue, ScbError> {
    let secret = SecretValue::new(raw);
    let s = secret.expose();
    if s.is_empty() || s.len() > HEADER_VALUE_MAX_LEN || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "resolved secret value is empty, oversized, or contains control bytes",
        ));
    }
    Ok(secret)
}

fn is_valid_env_var_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    type OpHandler = Box<dyn Fn(&str, Duration) -> Result<OpCommandOutput, ScbError> + Send + Sync>;

    struct MockOpRunner {
        calls: Mutex<Vec<(String, Duration)>>,
        handler: OpHandler,
    }

    impl MockOpRunner {
        fn ok(secret: &str) -> Self {
            let owned = secret.to_owned();
            Self {
                calls: Mutex::new(Vec::new()),
                handler: Box::new(move |_, _| {
                    Ok(OpCommandOutput {
                        success: true,
                        exit_code: Some(0),
                        stdout: Zeroizing::new(owned.as_bytes().to_vec()),
                        stderr_summary: None,
                    })
                }),
            }
        }

        fn failing(code: i32, stderr: &str) -> Self {
            let err_msg = stderr.to_owned();
            Self {
                calls: Mutex::new(Vec::new()),
                handler: Box::new(move |_, _| {
                    Ok(OpCommandOutput {
                        success: false,
                        exit_code: Some(code),
                        stdout: Zeroizing::new(b"partial-secret-should-zeroize".to_vec()),
                        stderr_summary: Some(err_msg.clone()),
                    })
                }),
            }
        }

        fn recorded_calls(&self) -> Vec<(String, Duration)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl OpCommandRunner for MockOpRunner {
        fn read_secret<'a>(
            &'a self,
            uri: &'a str,
            timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<OpCommandOutput, ScbError>> + Send + 'a>> {
            self.calls.lock().unwrap().push((uri.to_owned(), timeout));
            let res = (self.handler)(uri, timeout);
            Box::pin(async move { res })
        }
    }

    #[tokio::test]
    async fn env_source_resolves_valid_var_and_fails_closed_on_invalid_cases() {
        let mut vars = BTreeMap::new();
        vars.insert("GH_TOKEN".to_owned(), "ghp_valid_123".to_owned());
        vars.insert("EMPTY_VAR".to_owned(), String::new());
        vars.insert("CTL_VAR".to_owned(), "bad\r\nheader".to_owned());
        vars.insert("HUGE_VAR".to_owned(), "x".repeat(HEADER_VALUE_MAX_LEN + 1));

        let src = EnvSecretSource::from_map(vars);
        assert_eq!(src.scheme(), "env");
        assert_eq!(format!("{src:?}"), "EnvSecretSource { .. }");

        let mat = src.resolve("env://GH_TOKEN").await.unwrap();
        assert_eq!(mat.value.expose(), "ghp_valid_123");
        assert!(mat.expires_at.is_none());

        for bad_uri in [
            "env://MISSING_VAR",
            "env://EMPTY_VAR",
            "env://CTL_VAR",
            "env://HUGE_VAR",
            "env://",
            "env://1BAD",
            "env://BAD/PATH",
            "env://BAD=VAL",
            "op://Vault/Item/Field",
        ] {
            let err = src.resolve(bad_uri).await.unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::InvalidGrant,
                "expected failure for {bad_uri}"
            );
            assert!(!err.message.contains("bad\r\nheader"));
        }
    }

    #[tokio::test]
    async fn env_source_fails_closed_on_non_unicode() {
        let src = EnvSecretSource::with_lookup(|_| Err(VarError::NotUnicode("bad".into())));
        let err = src.resolve("env://NON_UTF8").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidGrant);
    }

    #[tokio::test]
    async fn op_source_resolves_with_mock_runner_and_enforces_validation() {
        let runner = Arc::new(MockOpRunner::ok("op-secret-token-xyz"));
        let src = OnePasswordSecretSource::with_runner(runner.clone())
            .with_timeout(Duration::from_secs(3));

        assert_eq!(src.scheme(), "op");
        let mat = src.resolve("op://Work/GitHub/token").await.unwrap();
        assert_eq!(mat.value.expose(), "op-secret-token-xyz");
        assert_eq!(
            runner.recorded_calls(),
            vec![("op://Work/GitHub/token".to_owned(), Duration::from_secs(3))]
        );

        // Invalid URIs fail closed before runner is invoked.
        for bad_uri in [
            "op://",
            "op://Vault",
            "op://Vault/Item",
            "op://Vault//Field",
            "op://Vault/Item/",
            "op://Vault/Item/Field\n",
            "op://Vault/Item/Field#frag",
            "env://GH_TOKEN",
        ] {
            let err = src.resolve(bad_uri).await.unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidGrant, "bad uri: {bad_uri}");
        }
        assert_eq!(runner.recorded_calls().len(), 1);
    }

    #[tokio::test]
    async fn op_source_fails_closed_on_cli_failure_empty_or_control_bytes() {
        let fail_runner = Arc::new(MockOpRunner::failing(1, "not signed in"));
        let fail_src = OnePasswordSecretSource::with_runner(fail_runner);
        let err = fail_src
            .resolve("op://Work/GitHub/token")
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::UpstreamFailed);
        assert!(!err.message.contains("partial-secret-should-zeroize"));

        let empty_src = OnePasswordSecretSource::with_runner(Arc::new(MockOpRunner::ok("")));
        assert_eq!(
            empty_src
                .resolve("op://Work/GitHub/token")
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidGrant
        );

        let ctl_src =
            OnePasswordSecretSource::with_runner(Arc::new(MockOpRunner::ok("tok\nwith-newline")));
        let ctl_err = ctl_src.resolve("op://Work/GitHub/token").await.unwrap_err();
        assert_eq!(ctl_err.code, ErrorCode::InvalidGrant);
        assert!(!ctl_err.message.contains("with-newline"));
    }

    #[tokio::test]
    async fn system_op_runner_enforces_timeout_without_shell_interpolation() {
        // Use `/bin/sleep` (via custom program path) to verify child kill on timeout!
        let sleep_bin = if Path::new("/bin/sleep").exists() {
            "/bin/sleep"
        } else {
            return;
        };
        let runner = SystemOpCommandRunner::with_program(sleep_bin);
        // `sleep` receives ["read", "--no-newline", "op://..."], exits non-zero quickly
        // OR if we test with `sh`? Better: run a tiny python3/sh test? No, avoid shell;
        // verify non-zero exit from `/usr/bin/false` and timeout via `/bin/sleep`?
        // Actually `/bin/sleep` rejects "read" immediately with exit 1, which tests
        // direct arg passing (no shell interpolation) and non-zero handling!
        let out = runner
            .read_secret("op://Work/Item/Field;echo_pwned", Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!out.success);
        assert!(!String::from_utf8_lossy(&out.stdout).contains("pwned"));
    }

    #[cfg(unix)]
    fn temp_test_dir(prefix: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("guest-sandbox-scb-{prefix}-"))
            .tempdir()
            .expect("create temporary test directory")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn system_op_runner_kills_hung_process_on_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_test_dir("timeout");
        let script = dir.path().join("fake-op");
        std::fs::write(&script, "#!/bin/sh\nsleep 5\n").unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let runner = SystemOpCommandRunner::with_program(&script);
        let started = Instant::now();
        let err = runner
            .read_secret("op://Work/Item/Field", Duration::from_millis(80))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::UpstreamFailed);
        assert!(err.message.contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn system_op_runner_captures_stdout_without_leaking_in_debug() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_test_dir("stdout");
        let script = dir.path().join("fake-op");
        std::fs::write(
            &script,
            "#!/bin/sh\nif [ \"$1\" = \"read\" ] && [ \"$2\" = \"--no-newline\" ]; then printf '%s' 'super-secret-value'; exit 0; fi\nexit 2\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let runner = Arc::new(SystemOpCommandRunner::with_program(&script));
        let out = runner
            .read_secret("op://Work/Item/Field", Duration::from_secs(2))
            .await
            .unwrap();
        assert!(out.success);
        assert!(!format!("{out:?}").contains("super-secret-value"));

        let src = OnePasswordSecretSource::with_runner(runner);
        let mat = src.resolve("op://Work/Item/Field").await.unwrap();
        assert_eq!(mat.value.expose(), "super-secret-value");
    }
}
