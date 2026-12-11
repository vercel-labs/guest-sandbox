//! Standalone HTTP/1.1 `CONNECT` and plaintext-refusal proxy adapter for [`ScbProxy`].

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http::StatusCode;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::dial::DialPolicy;
use crate::error::{ErrorBody, ErrorCode, ScbError};
use crate::proxy::ScbProxy;
use crate::types::split_authority;

const MAX_HEAD_BYTES: usize = 16 * 1024;
const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_CONCURRENT_CONNS: usize = 256;

/// Standalone HTTP/1.1 `CONNECT` and plaintext HTTP proxy wrapping [`ScbProxy`]
/// and [`DialPolicy`].
///
/// - `CONNECT host:port HTTP/1.1` requests are validated against authority rules
///   and [`DialPolicy`] (blocking loopback/metadata/denied IP literals before
///   tunnel setup) and acknowledged with `HTTP/1.1 200 Connection Established\r\n\r\n`.
///   - By default (`inspect_all == false`), only `(host, port)` pairs matching an
///     active SCB grant undergo Stage B TLS interception via [`ScbProxy::serve_intercepted_tls`];
///     unbound destinations pass through transparently as raw Stage A TCP tunnels
///     per SCB §6.2 so certificate-pinned clients continue to work.
///   - When `inspect_all == true`, all `CONNECT` tunnels undergo Stage B TLS
///     interception to block cross-host placeholder attempts with `403`.
/// - Non-`CONNECT` plaintext HTTP proxy requests are handed directly into
///   [`ScbProxy::serve_plain_http`] so credential placeholders and `inject` grants
///   fail closed with `403 scb_plaintext_refused`.
#[derive(Clone)]
pub struct ConnectServer {
    proxy: ScbProxy,
    dial_policy: DialPolicy,
    inspect_all: bool,
    conn_semaphore: Arc<Semaphore>,
}

impl std::fmt::Debug for ConnectServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectServer")
            .field("dial_policy", &self.dial_policy)
            .field("inspect_all", &self.inspect_all)
            .finish_non_exhaustive()
    }
}

impl ConnectServer {
    /// Creates a new [`ConnectServer`] wrapping `proxy` and enforcing `dial_policy`
    /// with selective Stage B TLS interception (`inspect_all = false`).
    #[must_use]
    pub fn new(proxy: ScbProxy, dial_policy: DialPolicy) -> Self {
        Self {
            proxy,
            dial_policy,
            inspect_all: false,
            conn_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_CONNS)),
        }
    }

    /// Enables or disables full TLS interception (`--inspect-all`) for unbound
    /// `CONNECT` destinations.
    #[must_use]
    pub const fn with_inspect_all(mut self, inspect_all: bool) -> Self {
        self.inspect_all = inspect_all;
        self
    }

    /// Configures the maximum number of concurrent proxy connections handled by [`Self::serve`].
    #[must_use]
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.conn_semaphore = Arc::new(Semaphore::new(max_connections.max(1)));
        self
    }

    /// Returns a reference to the underlying [`ScbProxy`].
    #[must_use]
    pub const fn proxy(&self) -> &ScbProxy {
        &self.proxy
    }

    /// Returns a reference to the [`DialPolicy`] enforced on `CONNECT` targets.
    #[must_use]
    pub const fn dial_policy(&self) -> &DialPolicy {
        &self.dial_policy
    }

    /// Accepts incoming proxy connections on `listener` until an accept error occurs.
    ///
    /// Per-connection errors are logged via `tracing::warn!` after redacting any
    /// known secret material from error messages.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if accepting from `listener` fails.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), ScbError> {
        loop {
            let Ok(permit) = self.conn_semaphore.clone().acquire_owned().await else {
                return Ok(());
            };
            let (stream, _peer) = listener.accept().await.map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("CONNECT proxy accept failed: {err}"),
                )
            })?;
            let server = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = server.handle_connection(stream).await {
                    let safe_msg = server.proxy.store().redact_secrets(&err.to_string());
                    tracing::warn!(
                        error_code = err.code.as_str(),
                        "CONNECT proxy connection error: {safe_msg}"
                    );
                }
            });
        }
    }

    /// Accepts incoming proxy connections on `listener` until `shutdown` resolves.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if accepting from `listener` fails.
    pub async fn serve_until<F>(&self, listener: TcpListener, shutdown: F) -> Result<(), ScbError>
    where
        F: std::future::Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        loop {
            let permit = tokio::select! {
                () = &mut shutdown => return Ok(()),
                res = self.conn_semaphore.clone().acquire_owned() => match res {
                    Ok(p) => p,
                    Err(_) => return Ok(()),
                },
            };
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                accepted = listener.accept() => {
                    let (stream, _peer) = accepted.map_err(|err| {
                        ScbError::new(
                            ErrorCode::UpstreamFailed,
                            format!("CONNECT proxy accept failed: {err}"),
                        )
                    })?;
                    let server = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) = server.handle_connection(stream).await {
                            let safe_msg = server.proxy.store().redact_secrets(&err.to_string());
                            tracing::warn!(error_code = err.code.as_str(), "CONNECT proxy connection error: {safe_msg}");
                        }
                    });
                }
            }
        }
    }

    /// Handles a single incoming TCP/byte stream for either `CONNECT` tunneling
    /// or plaintext HTTP proxy evaluation.
    ///
    /// # Errors
    /// Returns [`ScbError`] if reading, validating, or serving the stream fails.
    pub async fn handle_connection<S>(&self, mut stream: S) -> Result<(), ScbError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (buf, head_end) = read_initial_head(&mut stream).await?;
        if buf.is_empty() {
            return Ok(());
        }

        if is_connect_prefix(&buf) {
            return self.handle_connect_request(stream, buf, head_end).await;
        }

        if let Some(host) = extract_plain_http_host(&buf) {
            if let Err(err) = self.check_connect_policy(&host) {
                let redacted = self.proxy.store().redact_secrets(&err.message);
                let _ = write_http_error(
                    &mut stream,
                    err.code.http_status(),
                    err.code.as_str(),
                    &redacted,
                )
                .await;
                return Err(err);
            }
        }
        let prefixed = PrefixedStream::new(buf, stream);
        self.proxy.serve_plain_http(prefixed, None).await
    }

    async fn handle_connect_request<S>(
        &self,
        mut stream: S,
        mut buf: Vec<u8>,
        head_end: Option<usize>,
    ) -> Result<(), ScbError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let split_at = head_end.unwrap_or(buf.len());
        let trailing = buf.split_off(split_at);
        let head_bytes = buf;

        let target = match parse_connect_request(&head_bytes, head_end.is_some()) {
            Ok(parsed) => parsed,
            Err(err) => {
                let _ = write_http_error(
                    &mut stream,
                    err.status,
                    err.wire_code,
                    &self.proxy.store().redact_secrets(&err.message),
                )
                .await;
                return Err(ScbError::new(err.scb_code, err.message));
            }
        };

        if let Err(err) = self.check_connect_policy(&target.host) {
            let redacted = self.proxy.store().redact_secrets(&err.message);
            let _ = write_http_error(
                &mut stream,
                err.code.http_status(),
                err.code.as_str(),
                &redacted,
            )
            .await;
            return Err(err);
        }

        let should_intercept = self.inspect_all
            || self
                .proxy
                .store()
                .requires_tls_interception(&target.host, target.port);
        if should_intercept {
            write_connect_200(&mut stream).await?;
            let tunneled = PrefixedStream::new(trailing, stream);
            let buffered = BufReader::new(tunneled);
            return self
                .proxy
                .serve_intercepted_tls(buffered, Some(&target.host), Some(target.port))
                .await;
        }

        // Stage A selective TCP passthrough: dial upstream BEFORE writing 200 Connected.
        let mut upstream = match self
            .proxy
            .dialer()
            .dial_upstream(&target.host, target.port, false)
            .await
        {
            Ok(up) => up,
            Err(err) => {
                let redacted = self.proxy.store().redact_secrets(&err.message);
                let _ = write_http_error(
                    &mut stream,
                    err.code.http_status(),
                    err.code.as_str(),
                    &redacted,
                )
                .await;
                return Err(err);
            }
        };

        write_connect_200(&mut stream).await?;
        let mut tunneled = PrefixedStream::new(trailing, stream);
        tokio::io::copy_bidirectional(&mut tunneled, &mut upstream)
            .await
            .map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("CONNECT passthrough copy failed: {err}"),
                )
            })?;
        Ok(())
    }

    fn check_connect_policy(&self, host: &str) -> Result<(), ScbError> {
        if !self.dial_policy.default_allow && self.dial_policy.allow_cidrs.is_empty() {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "CONNECT refused: dial policy denies all destinations",
            ));
        }

        self.dial_policy.check_host(host)?;

        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.dial_policy.check_ip(ip);
        }

        if !self.dial_policy.allow_loopback && (host == "localhost" || host.ends_with(".localhost"))
        {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                format!("loopback hostname '{host}' refused by dial policy"),
            ));
        }

        Ok(())
    }
}

struct ConnectTarget {
    host: String,
    port: u16,
}

#[derive(Debug)]
struct ConnectParseError {
    status: StatusCode,
    wire_code: &'static str,
    scb_code: ErrorCode,
    message: String,
}

impl ConnectParseError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            wire_code: "scb_invalid_authority",
            scb_code: ErrorCode::AuthorityMismatch,
            message: message.into(),
        }
    }

    fn authority_mismatch(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            wire_code: ErrorCode::AuthorityMismatch.as_str(),
            scb_code: ErrorCode::AuthorityMismatch,
            message: message.into(),
        }
    }
}

async fn read_initial_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(Vec<u8>, Option<usize>), ScbError> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];

    let read_res = tokio::time::timeout(HEAD_READ_TIMEOUT, async {
        loop {
            if let Some(end) = find_header_end(&buf) {
                return Ok((buf, Some(end)));
            }
            if buf.len() >= MAX_HEAD_BYTES {
                if is_connect_prefix(&buf) {
                    return Err(ScbError::new(
                        ErrorCode::AuthorityMismatch,
                        "CONNECT request headers exceed maximum size",
                    ));
                }
                return Ok((buf, None));
            }
            let remaining = MAX_HEAD_BYTES - buf.len();
            let to_read = remaining.min(tmp.len());
            let n = stream.read(&mut tmp[..to_read]).await.map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("failed reading proxy request head: {err}"),
                )
            })?;
            if n == 0 {
                return Ok((buf, None));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await;

    match read_res {
        Ok(res) => res,
        Err(_) => Err(ScbError::new(
            ErrorCode::UpstreamFailed,
            "timed out reading initial proxy request head",
        )),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(pos + 4);
    }
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        // Ensure `\r\n\r\n` didn't appear at the exact same line boundary, already checked above.
        return Some(pos + 2);
    }
    None
}

fn is_connect_prefix(buf: &[u8]) -> bool {
    let Some(rest) = buf.strip_prefix(b"CONNECT") else {
        return false;
    };
    rest.is_empty() || matches!(rest[0], b' ' | b'\t' | b'\r' | b'\n')
}

fn parse_connect_request(
    head: &[u8],
    has_terminator: bool,
) -> Result<ConnectTarget, ConnectParseError> {
    if !has_terminator {
        return Err(ConnectParseError::bad_request(
            "incomplete CONNECT request headers",
        ));
    }
    if head.contains(&0) {
        return Err(ConnectParseError::bad_request(
            "CONNECT request contains NUL byte",
        ));
    }
    let text = std::str::from_utf8(head).map_err(|_| {
        ConnectParseError::bad_request("CONNECT request headers are not valid UTF-8")
    })?;

    let trimmed = text
        .strip_suffix("\r\n\r\n")
        .or_else(|| text.strip_suffix("\n\n"))
        .ok_or_else(|| ConnectParseError::bad_request("incomplete CONNECT request headers"))?;

    let mut lines = trimmed.split('\n').map(strip_strict_cr);
    let request_line = lines
        .next()
        .ok_or_else(|| ConnectParseError::bad_request("missing CONNECT request line"))??;

    let target = parse_connect_request_line(request_line)?;
    validate_connect_headers(lines, &target)?;
    Ok(target)
}

fn strip_strict_cr(line: &str) -> Result<&str, ConnectParseError> {
    if let Some(stripped) = line.strip_suffix('\r') {
        if stripped.contains('\r') {
            return Err(ConnectParseError::bad_request(
                "CONNECT header contains bare CR",
            ));
        }
        Ok(stripped)
    } else if line.contains('\r') {
        Err(ConnectParseError::bad_request(
            "CONNECT header contains bare CR",
        ))
    } else {
        Ok(line)
    }
}

fn parse_connect_request_line(request_line: &str) -> Result<ConnectTarget, ConnectParseError> {
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let raw_authority = parts
        .next()
        .ok_or_else(|| ConnectParseError::bad_request("missing CONNECT authority"))?;
    let version = parts
        .next()
        .ok_or_else(|| ConnectParseError::bad_request("missing HTTP version in CONNECT"))?;
    if parts.next().is_some() {
        return Err(ConnectParseError::bad_request(
            "extra whitespace in CONNECT request line",
        ));
    }
    if method != "CONNECT" {
        return Err(ConnectParseError::bad_request("invalid CONNECT method"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ConnectParseError::bad_request(format!(
            "unsupported HTTP version '{version}' for CONNECT"
        )));
    }
    parse_connect_authority(raw_authority)
}

fn validate_connect_headers<'a, I>(
    lines: I,
    target: &ConnectTarget,
) -> Result<(), ConnectParseError>
where
    I: Iterator<Item = Result<&'a str, ConnectParseError>>,
{
    let mut host_headers = Vec::new();
    for line_res in lines {
        let line = line_res?;
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ConnectParseError::bad_request(
                "obsolete line folding is forbidden in CONNECT headers",
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(ConnectParseError::bad_request(
                "malformed header line in CONNECT request",
            ));
        };
        if !is_valid_header_name(name) {
            return Err(ConnectParseError::bad_request(
                "invalid header name in CONNECT request",
            ));
        }
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(ConnectParseError::bad_request(
                "invalid control character in CONNECT header value",
            ));
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length")
        {
            return Err(ConnectParseError::bad_request(
                "message body headers are forbidden on CONNECT requests",
            ));
        }
        if name.eq_ignore_ascii_case("host") {
            host_headers.push(val.trim().to_owned());
        }
    }

    if host_headers.len() > 1 {
        return Err(ConnectParseError::authority_mismatch(
            "multiple Host headers in CONNECT request",
        ));
    }
    if let Some(raw_host) = host_headers.first() {
        let Some((hdr_host, hdr_port)) = split_authority(raw_host) else {
            return Err(ConnectParseError::bad_request(
                "malformed Host header in CONNECT request",
            ));
        };
        if hdr_host != target.host {
            return Err(ConnectParseError::authority_mismatch(format!(
                "CONNECT Host '{hdr_host}' does not match authority '{}'",
                target.host
            )));
        }
        if let Some(p) = hdr_port {
            if p != target.port {
                return Err(ConnectParseError::authority_mismatch(format!(
                    "CONNECT Host port {p} does not match authority port {}",
                    target.port
                )));
            }
        }
    }
    Ok(())
}

fn parse_connect_authority(raw: &str) -> Result<ConnectTarget, ConnectParseError> {
    if raw.is_empty()
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('@')
        || raw.contains('*')
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(ConnectParseError::bad_request(
            "malformed CONNECT authority",
        ));
    }

    let Some((host, Some(port))) = split_authority(raw) else {
        return Err(ConnectParseError::bad_request(
            "CONNECT authority must be host:port with nonzero port",
        ));
    };

    if raw.starts_with('[') {
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => return Ok(ConnectTarget { host, port }),
            _ => {
                return Err(ConnectParseError::bad_request(
                    "malformed bracketed IPv6 literal in CONNECT authority",
                ));
            }
        }
    }

    if !is_valid_connect_host(&host) {
        return Err(ConnectParseError::bad_request(
            "invalid host in CONNECT authority",
        ));
    }

    Ok(ConnectTarget { host, port })
}

fn is_valid_connect_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'a'..=b'z'
                    | b'A'..=b'Z'
            )
        })
}

fn extract_plain_http_host(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let req_line = lines.next()?;
    let target = req_line.split_whitespace().nth(1)?;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                if let Some((host, _)) = split_authority(val.trim()) {
                    return Some(host);
                }
            }
        }
    }

    if let Some(after_scheme) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
        .or_else(|| target.strip_prefix("https://"))
        .or_else(|| target.strip_prefix("HTTPS://"))
    {
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if let Some((host, _)) = split_authority(authority) {
            return Some(host);
        }
    }
    None
}

async fn write_connect_200<W: AsyncWrite + Unpin>(stream: &mut W) -> Result<(), ScbError> {
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed writing CONNECT 200 response: {err}"),
            )
        })?;
    stream.flush().await.map_err(|err| {
        ScbError::new(
            ErrorCode::UpstreamFailed,
            format!("failed flushing CONNECT 200 response: {err}"),
        )
    })
}

async fn write_http_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: StatusCode,
    wire_code: &str,
    message: &str,
) -> Result<(), std::io::Error> {
    let payload = if let Ok(code) =
        serde_json::from_value::<ErrorCode>(serde_json::Value::String(wire_code.to_owned()))
    {
        serde_json::to_vec(&ErrorBody {
            error_code: code,
            message: message.to_owned(),
            missing_capabilities: Vec::new(),
        })
        .unwrap_or_else(|_| {
            br#"{"error_code":"scb_upstream_failed","message":"internal error"}"#.to_vec()
        })
    } else {
        serde_json::to_vec(&serde_json::json!({
            "error_code": wire_code,
            "message": message,
        }))
        .unwrap_or_else(|_| {
            br#"{"error_code":"scb_invalid_authority","message":"bad request"}"#.to_vec()
        })
    };

    let reason = status.canonical_reason().unwrap_or("Error");
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nX-Scb-Error: {wire_code}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        status.as_u16(),
        payload.len()
    );
    writer.write_all(head.as_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await
}

/// Async stream adapter replaying already-buffered `prefix` bytes before reading from `inner`.
struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    const fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let avail = &self.prefix[self.offset..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.offset += n;
            if self.offset == self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_authority_rejects_malformed_inputs() {
        assert!(parse_connect_authority("api.example.test").is_err());
        assert!(parse_connect_authority("api.example.test:0").is_err());
        assert!(parse_connect_authority("api.example.test:70000").is_err());
        assert!(parse_connect_authority("user@api.example.test:443").is_err());
        assert!(parse_connect_authority("api.example.test/path:443").is_err());
        assert!(parse_connect_authority("*.example.test:443").is_err());
        assert!(parse_connect_authority("[not-ipv6]:443").is_err());
        assert!(parse_connect_authority(":443").is_err());

        let ok_dns = parse_connect_authority("API.Example.Test:443").unwrap();
        assert_eq!(ok_dns.host, "api.example.test");
        assert_eq!(ok_dns.port, 443);

        let ok_v6 = parse_connect_authority("[2001:db8::1]:8443").unwrap();
        assert_eq!(ok_v6.host, "2001:db8::1");
        assert_eq!(ok_v6.port, 8443);
    }

    #[test]
    fn connect_request_validation_enforces_host_and_no_body_headers() {
        let valid = b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\nUser-Agent: test\r\n\r\n";
        let target = parse_connect_request(valid, true).unwrap();
        assert_eq!(target.host, "api.example.test");
        assert_eq!(target.port, 443);

        let host_mismatch =
            b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: other.example.test:443\r\n\r\n";
        assert_eq!(
            parse_connect_request(host_mismatch, true)
                .err()
                .unwrap()
                .scb_code,
            ErrorCode::AuthorityMismatch
        );

        let with_cl = b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\nContent-Length: 10\r\n\r\n";
        assert!(parse_connect_request(with_cl, true).is_err());

        let with_te = b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(parse_connect_request(with_te, true).is_err());
    }
}
