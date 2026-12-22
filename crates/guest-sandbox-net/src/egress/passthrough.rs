//! Stage B passthrough TCP/HTTP forwarding and shared bounded HTTP/1.x wire primitives.

use crate::egress::classify::{
    extract_uri_authority, extract_uri_scheme, find_header_terminator, Classification,
};
use crate::egress::http_relay::{
    relay_http_response, GuestCloseMode, HttpResponseRelayOptions, HttpResponseRelayOutcome,
};
use crate::egress::mitm::{extract_origin_target, write_scb_error_response};
use crate::egress::plan::{Plan, REASON_ALLOW_ALL, REASON_SUBNET_ALLOWED};
use crate::egress::EgressProxy;
use crate::error::{NetError, NetResult};
use crate::policy::valid_token;
use bytes::Bytes;
use guest_sandbox_scb::proxy::BoxedAsyncStream;
use guest_sandbox_scb::{
    evaluate_request, ErrorCode, EvalOutcome, ProxyRequest, RequestHeader, ScbError,
};
use http::Version;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "Connection",
    "Proxy-Connection",
    "Keep-Alive",
    "Proxy-Authenticate",
    "Proxy-Authorization",
    "Te",
    "Trailer",
    "Transfer-Encoding",
    "Upgrade",
];

/// An async stream wrapper that replays an already-consumed `prefix` byte buffer before
/// reading from `inner`, while forwarding writes directly to `inner`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    /// Creates a [`PrefixedStream`] replaying `prefix` before reading from `inner`.
    #[must_use]
    pub const fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    /// Consumes the wrapper and returns `(remaining_prefix, inner)`.
    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, S) {
        let rem = if self.pos < self.prefix.len() {
            self.prefix[self.pos..].to_vec()
        } else {
            Vec::new()
        };
        (rem, self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = self.prefix.len() - self.pos;
            let to_copy = avail.min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + to_copy]);
            self.pos += to_copy;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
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
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Executes a `Step::PassthroughTcp` flow (either raw TCP splice or plaintext HTTP proxy).
pub async fn execute_passthrough<S>(
    proxy: &EgressProxy,
    guest: S,
    classification: Classification,
    plan: &Plan,
) -> NetResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if classification.class == crate::egress::classify::FlowClass::Http {
        return passthrough_http(proxy, guest, classification, plan).await;
    }
    let prefixed = PrefixedStream::new(classification.prefix, guest);
    passthrough_tcp(proxy, prefixed, plan).await
}

/// Splices a guest stream directly to the validated outbound TCP destination (`passthrough_tcp`),
/// registering the connection under `plan.revision` and waiting for both directions to finish
/// (or cancelling immediately on revision revocation/expiry or lease deadline).
pub async fn passthrough_tcp<S>(proxy: &EgressProxy, guest: S, plan: &Plan) -> NetResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (host, port, admitted) = plan_dial_target(plan);
    let mut dial_ctx = proxy.connections().dial_context(plan.revision);
    let outbound = proxy
        .dial_tcp(plan.revision, &host, port, admitted, &mut dial_ctx)
        .await?;

    let Some((cancel_rx, _reg)) = proxy.connections().add_cancel_for_revision(plan.revision) else {
        return Ok(());
    };

    copy_bidirectional_cancellable_until_lease(guest, outbound, cancel_rx, proxy, plan.revision)
        .await;
    Ok(())
}

/// Executes plaintext HTTP/1.x passthrough (`passthrough_http`), delegating to
/// `ScbProxy::serve_plain_http` when `has_scb_state` is true so placeholder/inject attempts
/// over plaintext fail closed with `403 scb_plaintext_refused`.
pub async fn passthrough_http<S>(
    proxy: &EgressProxy,
    mut guest: S,
    classification: Classification,
    plan: &Plan,
) -> NetResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if proxy.has_scb_state() {
        if let Some(scb_proxy) = proxy.scb_proxy() {
            if plan.reason == REASON_ALLOW_ALL {
                let prefixed = PrefixedStream::new(classification.prefix, guest);
                let mut dial_ctx = proxy.connections().dial_context(plan.revision);
                let Some((mut cancel_rx, _reg)) =
                    proxy.connections().add_cancel_for_revision(plan.revision)
                else {
                    return Ok(());
                };
                tokio::select! {
                    biased;
                    () = dial_ctx.cancelled() => return Ok(()),
                    () = wait_cancelled(&mut cancel_rx) => return Ok(()),
                    res = scb_proxy.serve_plain_http_pinned(prefixed, Some(&plan.host), Some(plan.port)) => {
                        return res.map_err(|err| NetError::Backend(format!("egress: scb plain http: {err}")));
                    }
                }
            }

            let req = classification.http_request.ok_or_else(|| {
                NetError::Backend("egress: missing parsed HTTP request".to_string())
            })?;
            let host_headers: Vec<String> = req
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone())
                .collect();
            let non_host_headers: Vec<RequestHeader> = req
                .headers
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                .map(|(k, v)| RequestHeader {
                    name: k.clone(),
                    value: v.clone(),
                })
                .collect();
            let scb_req = ProxyRequest {
                is_tls: false,
                sni: None,
                pinned_host: Some(plan.host.clone()),
                uri_scheme: extract_uri_scheme(&req.raw_target).map(str::to_owned),
                uri_authority: extract_uri_authority(&req.raw_target).map(str::to_owned),
                host_headers,
                connected_port: plan.port,
                method: req.method.clone(),
                raw_target: extract_origin_target(&req.raw_target),
                headers: non_host_headers,
            };
            match evaluate_request(scb_proxy.store(), &scb_req) {
                Err(scb_err) => {
                    let _ = write_scb_error_response(&mut guest, scb_proxy, &scb_err).await;
                    return Ok(());
                }
                Ok(EvalOutcome::Forward(_)) => {
                    let refused = ScbError::new(
                        ErrorCode::PlaintextRefused,
                        "credential grant cannot execute over plaintext HTTP",
                    );
                    let _ = write_scb_error_response(&mut guest, scb_proxy, &refused).await;
                    return Ok(());
                }
                Ok(EvalOutcome::Passthrough(_)) => {
                    return passthrough_http_direct(proxy, guest, req, plan).await;
                }
            }
        }
    }

    let req = classification
        .http_request
        .ok_or_else(|| NetError::Backend("egress: missing parsed HTTP request".to_string()))?;

    passthrough_http_direct(proxy, guest, req, plan).await
}

async fn passthrough_http_direct<S>(
    proxy: &EgressProxy,
    guest: S,
    req: crate::egress::classify::ClassifiedHttpRequest,
    plan: &Plan,
) -> NetResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (host, port, admitted) = plan_dial_target(plan);
    let mut dial_ctx = proxy.connections().dial_context(plan.revision);
    let outbound = proxy
        .dial_tcp(plan.revision, &host, port, admitted, &mut dial_ctx)
        .await?;

    let Some((mut cancel_rx, _reg)) = proxy.connections().add_cancel_for_revision(plan.revision)
    else {
        return Ok(());
    };

    let (guest_rd, mut guest_wr) = tokio::io::split(guest);
    let upgrade = is_upgrade_header_pair(&req.headers);
    let Ok(req_body_mode) = detect_request_body_mode(&req.headers) else {
        let _ = guest_wr.shutdown().await;
        return Err(NetError::InvalidInput(
            "egress: invalid HTTP request body framing".to_string(),
        ));
    };

    let head_bytes =
        build_passthrough_request_head(&req, upgrade, req_body_mode == BodyMode::Chunked);
    let mut guest_reader = WireReader::with_buf(guest_rd, req.body_overread);
    let (up_rd, mut up_wr) = tokio::io::split(outbound);
    let write_fut = async {
        up_wr.write_all(&head_bytes).await?;
        match req_body_mode {
            BodyMode::ContentLength(len) => {
                Box::pin(guest_reader.stream_exact_to(&mut up_wr, len, false)).await?;
            }
            BodyMode::Chunked => {
                Box::pin(guest_reader.stream_chunked_to(&mut up_wr, false)).await?;
            }
            BodyMode::None | BodyMode::UntilEof => {}
        }
        up_wr.flush().await
    };

    tokio::select! {
        biased;
        () = wait_cancelled(&mut cancel_rx) => return Ok(()),
        res = write_fut => {
            if let Err(err) = res {
                let _ = guest_wr.shutdown().await;
                return Err(NetError::Backend(format!("egress: upstream request write failed: {err}")));
            }
        }
    }

    let mut up_reader = WireReader::new(up_rd);
    let relay_outcome = {
        let relay_fut = relay_http_response(
            &mut up_reader,
            &mut guest_wr,
            HttpResponseRelayOptions {
                req_method: &req.method,
                req_headers: &req.headers,
                upgrade,
                close_mode: GuestCloseMode::CloseAndShutdown,
                header_timeout: Some(proxy.timeouts().upstream_header_timeout),
                flush_each: false,
                headers_sent: None,
            },
        );
        tokio::select! {
            biased;
            () = wait_cancelled(&mut cancel_rx) => return Ok(()),
            res = relay_fut => match res {
                Ok(outcome) => outcome,
                Err(err) => {
                    let _ = guest_wr.shutdown().await;
                    return Err(err);
                }
            }
        }
    };

    if matches!(relay_outcome, HttpResponseRelayOutcome::Upgraded) {
        let guest_joined = SplitStream {
            rd: guest_reader.into_prefixed(),
            wr: guest_wr,
        };
        let up_joined = SplitStream {
            rd: up_reader.into_prefixed(),
            wr: up_wr,
        };
        copy_bidirectional_cancellable(guest_joined, up_joined, cancel_rx).await;
    }

    Ok(())
}

fn build_passthrough_request_head(
    req: &crate::egress::classify::ClassifiedHttpRequest,
    upgrade: bool,
    chunked: bool,
) -> Vec<u8> {
    let mut out_headers = req.headers.clone();
    strip_hop_by_hop_vec(&mut out_headers, upgrade);
    out_headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("proxy-connection")
            && !k.eq_ignore_ascii_case("host")
            && !k.eq_ignore_ascii_case("expect")
    });
    if chunked {
        out_headers.push(("Transfer-Encoding".to_string(), "chunked".to_string()));
    }

    let mut head_bytes = Vec::with_capacity(512);
    head_bytes.extend_from_slice(req.method.as_bytes());
    head_bytes.push(b' ');
    head_bytes.extend_from_slice(req.raw_target.as_bytes());
    head_bytes.push(b' ');
    head_bytes.extend_from_slice(version_str(req.version).as_bytes());
    head_bytes.extend_from_slice(b"\r\nHost: ");
    head_bytes.extend_from_slice(req.host_header.as_bytes());
    head_bytes.extend_from_slice(b"\r\n");
    for (k, v) in &out_headers {
        head_bytes.extend_from_slice(k.as_bytes());
        head_bytes.extend_from_slice(b": ");
        head_bytes.extend_from_slice(v.as_bytes());
        head_bytes.extend_from_slice(b"\r\n");
    }
    head_bytes.extend_from_slice(b"\r\n");
    head_bytes
}

pub(crate) fn plan_dial_target(plan: &Plan) -> (String, u16, Option<IpAddr>) {
    let admitted = if plan.reason == REASON_SUBNET_ALLOWED {
        plan.dial_host.parse::<IpAddr>().ok()
    } else {
        None
    };
    (plan.dial_host.clone(), plan.port, admitted)
}

pub(crate) async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

/// Splices `a` and `b` until EOF, cancellation via `cancel_rx`, or the active policy lease
/// for `revision` expiring (re-checking the current snapshot on wake so same-revision lease
/// extensions keep the flow alive while unrenewed leases fail closed even if the background
/// expiry thread could not run).
pub(crate) async fn copy_bidirectional_cancellable_until_lease<A, B>(
    a: A,
    b: B,
    mut cancel_rx: watch::Receiver<bool>,
    proxy: &EgressProxy,
    revision: u64,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let a_to_b = async {
        let _ = tokio::io::copy(&mut ar, &mut bw).await;
        let _ = bw.shutdown().await;
    };
    let b_to_a = async {
        let _ = tokio::io::copy(&mut br, &mut aw).await;
        let _ = aw.shutdown().await;
    };

    let lease_expiry = async {
        loop {
            let Some(deadline) = proxy.lease_deadline_for_revision(revision) else {
                // Either no bounded lease was set (unbounded policy) or revision already moved on
                // (in which case `cancel_rx` will fire). Check whether policy already expired.
                let current = proxy.policies().current();
                if current.revision != revision || current.expired() {
                    break;
                }
                std::future::pending::<()>().await;
                return;
            };
            match deadline.duration_since(std::time::SystemTime::now()) {
                Ok(remaining) if !remaining.is_zero() => {
                    tokio::time::sleep(remaining).await;
                }
                _ => {
                    // Re-check after waking in case a same-revision lease renewal extended the deadline.
                    let current = proxy.policies().current();
                    if current.revision != revision || current.expired() {
                        break;
                    }
                    if let Some(updated) = proxy.lease_deadline_for_revision(revision) {
                        if let Ok(rem) = updated.duration_since(std::time::SystemTime::now()) {
                            if !rem.is_zero() {
                                continue;
                            }
                        }
                    }
                    break;
                }
            }
        }
    };

    tokio::select! {
        biased;
        () = wait_cancelled(&mut cancel_rx) => {}
        () = lease_expiry => {}
        _ = async { tokio::join!(a_to_b, b_to_a) } => {}
    }
}

pub(crate) async fn copy_bidirectional_cancellable<A, B>(
    a: A,
    b: B,
    mut cancel_rx: watch::Receiver<bool>,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let a_to_b = async {
        let _ = tokio::io::copy(&mut ar, &mut bw).await;
        let _ = bw.shutdown().await;
    };
    let b_to_a = async {
        let _ = tokio::io::copy(&mut br, &mut aw).await;
        let _ = aw.shutdown().await;
    };

    tokio::select! {
        biased;
        () = wait_cancelled(&mut cancel_rx) => {}
        _ = async { tokio::join!(a_to_b, b_to_a) } => {}
    }
}

pub(crate) struct SplitStream<R, W> {
    pub rd: R,
    pub wr: W,
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for SplitStream<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.rd).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for SplitStream<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.wr).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wr).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wr).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HeadReadError {
    Eof,
    TooLarge,
    Timeout,
    Io,
}

pub(crate) struct WireReader<R> {
    inner: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> WireReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Vec::new(),
        }
    }

    pub fn with_buf(inner: R, buf: Vec<u8>) -> Self {
        Self { inner, buf }
    }

    pub fn into_prefixed(self) -> PrefixedStream<R> {
        PrefixedStream::new(self.buf, self.inner)
    }

    pub async fn read_head_bounded(
        &mut self,
        max_bytes: usize,
        timeout_dur: Option<Duration>,
    ) -> Result<Vec<u8>, HeadReadError> {
        let fut = self.read_head_bounded_inner(max_bytes);
        match timeout_dur {
            Some(dur) => tokio::time::timeout(dur, fut)
                .await
                .map_err(|_| HeadReadError::Timeout)?,
            None => fut.await,
        }
    }

    async fn read_head_bounded_inner(
        &mut self,
        max_bytes: usize,
    ) -> Result<Vec<u8>, HeadReadError> {
        let mut tmp = [0u8; 8192];
        let mut scanned_len = 0usize;
        loop {
            let search_start = scanned_len.saturating_sub(3);
            if let Some(rel_end) = find_header_terminator(&self.buf[search_start..]) {
                let end = search_start + rel_end;
                if end > max_bytes {
                    return Err(HeadReadError::TooLarge);
                }
                let head = self.buf.drain(..end).collect();
                return Ok(head);
            }
            scanned_len = self.buf.len();
            if self.buf.len() > max_bytes {
                return Err(HeadReadError::TooLarge);
            }
            let n = self
                .inner
                .read(&mut tmp)
                .await
                .map_err(|_| HeadReadError::Io)?;
            if n == 0 {
                return if self.buf.is_empty() {
                    Err(HeadReadError::Eof)
                } else {
                    Err(HeadReadError::Io)
                };
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    pub async fn stream_exact_to<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        mut remaining: u64,
        flush_each: bool,
    ) -> io::Result<()> {
        if !self.buf.is_empty() && remaining > 0 {
            let take =
                usize::try_from(remaining.min(self.buf.len() as u64)).unwrap_or(self.buf.len());
            writer.write_all(&self.buf[..take]).await?;
            self.buf.drain(..take);
            remaining -= take as u64;
            if flush_each {
                writer.flush().await?;
            }
        }
        let mut tmp = vec![0u8; 16384];
        while remaining > 0 {
            let max_read = usize::try_from(remaining.min(tmp.len() as u64)).unwrap_or(tmp.len());
            let n = self.inner.read(&mut tmp[..max_read]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during Content-Length body",
                ));
            }
            writer.write_all(&tmp[..n]).await?;
            remaining -= n as u64;
            if flush_each {
                writer.flush().await?;
            }
        }
        Ok(())
    }

    pub async fn stream_chunked_to<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        flush_each: bool,
    ) -> io::Result<()> {
        const MAX_TRAILER_BYTES: usize = 64 * 1024;
        const MAX_TRAILER_LINES: usize = 128;

        loop {
            let line = self.read_crlf_line(16 * 1024).await?;
            let line_str = std::str::from_utf8(&line)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 chunk line"))?;
            let trimmed = line_str
                .strip_suffix("\r\n")
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing CRLF"))?;
            if trimmed
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid control byte in chunk line",
                ));
            }
            let size_hex = trimmed.split(';').next().unwrap_or("").trim();
            if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid chunk size",
                ));
            }
            let chunk_size = u64::from_str_radix(size_hex, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;

            let canonical_size_line = format!("{chunk_size:x}\r\n");
            writer.write_all(canonical_size_line.as_bytes()).await?;
            if chunk_size == 0 {
                let mut total_trailer_bytes = 0usize;
                let mut trailer_lines = 0usize;
                loop {
                    let trailer = self.read_crlf_line(16 * 1024).await?;
                    if trailer == b"\r\n" {
                        writer.write_all(&trailer).await?;
                        break;
                    }
                    trailer_lines += 1;
                    total_trailer_bytes = total_trailer_bytes.saturating_add(trailer.len());
                    if trailer_lines > MAX_TRAILER_LINES || total_trailer_bytes > MAX_TRAILER_BYTES
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk trailer section exceeds limits",
                        ));
                    }
                    validate_chunk_trailer_line(&trailer)?;
                    writer.write_all(&trailer).await?;
                }
                writer.flush().await?;
                return Ok(());
            }

            Box::pin(self.stream_exact_to(writer, chunk_size, flush_each)).await?;
            let mut crlf = [0u8; 2];
            self.read_exact_bytes(&mut crlf).await?;
            if &crlf != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing CRLF after chunk body",
                ));
            }
            writer.write_all(&crlf).await?;
            if flush_each {
                writer.flush().await?;
            }
        }
    }

    pub async fn stream_until_eof_to<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        flush_each: bool,
    ) -> io::Result<()> {
        if !self.buf.is_empty() {
            writer.write_all(&self.buf).await?;
            self.buf.clear();
            if flush_each {
                writer.flush().await?;
            }
        }
        let mut tmp = vec![0u8; 16384];
        loop {
            let n = self.inner.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            writer.write_all(&tmp[..n]).await?;
            if flush_each {
                writer.flush().await?;
            }
        }
        Ok(())
    }

    async fn read_exact_bytes(&mut self, mut dst: &mut [u8]) -> io::Result<()> {
        if !self.buf.is_empty() {
            let take = dst.len().min(self.buf.len());
            dst[..take].copy_from_slice(&self.buf[..take]);
            self.buf.drain(..take);
            dst = &mut dst[take..];
        }
        if !dst.is_empty() {
            self.inner.read_exact(dst).await?;
        }
        Ok(())
    }

    async fn read_crlf_line(&mut self, max_len: usize) -> io::Result<Vec<u8>> {
        let mut tmp = [0u8; 2048];
        let mut scanned_len = 0usize;
        loop {
            let search_start = scanned_len.saturating_sub(1);
            if let Some(rel_pos) = self.buf[search_start..]
                .windows(2)
                .position(|w| w == b"\r\n")
            {
                let pos = search_start + rel_pos;
                if self.buf[..pos]
                    .iter()
                    .any(|&b| matches!(b, b'\r' | b'\n' | 0))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bare CR, LF, or NUL in chunked line",
                    ));
                }
                let end = pos + 2;
                if end > max_len {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
                }
                return Ok(self.buf.drain(..end).collect());
            }
            scanned_len = self.buf.len();
            if self.buf.len() >= max_len {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            let n = self.inner.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading chunk line",
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

fn validate_chunk_trailer_line(trailer: &[u8]) -> io::Result<()> {
    let text = std::str::from_utf8(trailer)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 chunk trailer"))?;
    let line = text
        .strip_suffix("\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "trailer missing CRLF"))?;
    let (name, value) = line
        .split_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed chunk trailer"))?;
    if !valid_token(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid chunk trailer field name",
        ));
    }
    if FORBIDDEN_TRAILER_HEADERS
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "forbidden framing/routing header in chunk trailer",
        ));
    }
    if !value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid control byte in chunk trailer value",
        ));
    }
    Ok(())
}

const FORBIDDEN_TRAILER_HEADERS: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "host",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "proxy-connection",
    "authorization",
    "proxy-authorization",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BodyMode {
    None,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

pub(crate) struct ParsedResponseHead {
    pub version: Version,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

pub(crate) fn parse_response_head(raw: &[u8]) -> Option<ParsedResponseHead> {
    let text = std::str::from_utf8(raw).ok()?;
    let trimmed = text.strip_suffix("\r\n\r\n")?;
    let mut lines = trimmed.split("\r\n");
    let status_line = lines.next()?;
    if status_line.contains('\n') || status_line.contains('\r') || status_line.contains('\0') {
        return None;
    }
    let (ver_str, rest) = status_line.split_once(' ')?;
    let version = match ver_str {
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/1.0" => Version::HTTP_10,
        _ => return None,
    };
    let (code_str, reason) = rest.split_once(' ').unwrap_or((rest, ""));
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = code_str.parse().ok()?;
    if !(100..=599).contains(&status) {
        return None;
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() || line.contains('\n') || line.contains('\r') || line.contains('\0') {
            return None;
        }
        let (name, val) = line.split_once(':')?;
        if !valid_token(name) {
            return None;
        }
        headers.push((name.to_owned(), val.trim().to_owned()));
    }

    Some(ParsedResponseHead {
        version,
        status,
        reason: reason.to_owned(),
        headers,
    })
}

pub(crate) fn detect_request_body_mode(headers: &[(String, String)]) -> Result<BodyMode, ()> {
    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;

    for (name, val) in headers {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            let tokens: Vec<&str> = val
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.len() != 1 || !tokens[0].eq_ignore_ascii_case("chunked") {
                return Err(());
            }
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let trimmed = val.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let parsed = trimmed.parse::<u64>().map_err(|_| ())?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(());
                }
            }
            content_length = Some(parsed);
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(());
    }
    if is_chunked {
        return Ok(BodyMode::Chunked);
    }
    Ok(match content_length {
        Some(0) | None => BodyMode::None,
        Some(n) => BodyMode::ContentLength(n),
    })
}

pub(crate) fn detect_response_body_mode(
    req_method: &str,
    status: u16,
    headers: &[(String, String)],
) -> Result<BodyMode, ()> {
    if req_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok(BodyMode::None);
    }
    let mut te_tokens: Vec<String> = Vec::new();
    let mut saw_te = false;
    let mut content_length: Option<u64> = None;
    for (name, val) in headers {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            saw_te = true;
            for tok in val.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                te_tokens.push(tok.to_ascii_lowercase());
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            for part in val.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(());
                }
                let parsed = trimmed.parse::<u64>().map_err(|_| ())?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(());
                    }
                }
                content_length = Some(parsed);
            }
        }
    }
    if saw_te {
        // RFC 9112 §6.3: when Transfer-Encoding is present on a response it
        // overrides Content-Length (and the proxy strips Content-Length before
        // forwarding), but `chunked` must be the final transfer-coding token
        // and appear at most once.
        if te_tokens.is_empty() {
            return Err(());
        }
        let chunked_count = te_tokens.iter().filter(|t| t.as_str() == "chunked").count();
        if chunked_count > 1 {
            return Err(());
        }
        if te_tokens.last().map(String::as_str) == Some("chunked") {
            return Ok(BodyMode::Chunked);
        }
        return Err(());
    }
    Ok(match content_length {
        Some(len) => BodyMode::ContentLength(len),
        None => BodyMode::UntilEof,
    })
}

pub(crate) fn is_upgrade_header_pair(headers: &[(String, String)]) -> bool {
    let has_conn_upgrade = has_header_token_vec(headers, "connection", "upgrade");
    let has_upgrade = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && !v.trim().is_empty());
    has_conn_upgrade && has_upgrade
}

pub(crate) fn has_header_token_vec(headers: &[(String, String)], name: &str, token: &str) -> bool {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .any(|(_, v)| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
}

pub(crate) fn header_first_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn strip_hop_by_hop_vec(headers: &mut Vec<(String, String)>, keep_upgrade: bool) {
    strip_hop_by_hop_vec_protected(headers, keep_upgrade, &[]);
}

pub(crate) fn strip_hop_by_hop_vec_protected(
    headers: &mut Vec<(String, String)>,
    keep_upgrade: bool,
    protected_lower: &[String],
) {
    let mut nominated = Vec::new();
    for (k, v) in headers.iter() {
        if k.eq_ignore_ascii_case("connection") {
            for part in v.split(',') {
                let trimmed = part.trim();
                let lower = trimmed.to_ascii_lowercase();
                if !(lower.is_empty()
                    || (keep_upgrade && lower == "upgrade")
                    || matches!(
                        lower.as_str(),
                        "host" | "content-length" | "transfer-encoding"
                    )
                    || protected_lower.iter().any(|p| p == &lower))
                {
                    nominated.push(lower);
                }
            }
        }
    }

    headers.retain(|(k, _)| {
        let lower = k.to_ascii_lowercase();
        if keep_upgrade && (lower == "connection" || lower == "upgrade") {
            return true;
        }
        if nominated.iter().any(|n| n == &lower) {
            return false;
        }
        !HOP_BY_HOP_HEADERS
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&lower))
    });
}

pub(crate) fn serialize_response_head(
    version: Version,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
) -> Bytes {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(version_str(version).as_bytes());
    out.push(b' ');
    out.extend_from_slice(status.to_string().as_bytes());
    if !reason.is_empty() {
        out.push(b' ');
        out.extend_from_slice(reason.as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    for (k, v) in headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Bytes::from(out)
}

pub(crate) const fn version_str(version: Version) -> &'static str {
    match version {
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    }
}

/// Helper used by `EgressProxy` to wrap an already-connected boxed stream.
pub(crate) fn boxed_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    s: S,
) -> BoxedAsyncStream {
    Box::new(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::classify::classify;
    use crate::egress::connections::ConnectionRegistry;
    use crate::egress::plan::plan_flow;
    use crate::egress::service_conns::ScbHybridConnections;
    use crate::policy::{HostRule, PolicyMode, PolicySnapshot, PolicyStore, SubnetSet};
    use guest_sandbox_scb::{GrantStore, ScbProxy};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn detect_request_body_mode_rejects_plus_sign_and_te_cl_smuggling() {
        assert!(
            detect_request_body_mode(&[("Content-Length".to_string(), "+5".to_string(),)]).is_err()
        );
        assert!(detect_request_body_mode(&[
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Content-Length".to_string(), "5".to_string()),
        ])
        .is_err());
        assert!(detect_request_body_mode(&[
            ("Content-Length".to_string(), "5".to_string()),
            ("Content-Length".to_string(), "6".to_string()),
        ])
        .is_err());
        assert!(detect_request_body_mode(&[
            ("Transfer-Encoding".to_string(), "gzip".to_string(),)
        ])
        .is_err());
        assert_eq!(
            detect_request_body_mode(&[("Content-Length".to_string(), "5".to_string())]).unwrap(),
            BodyMode::ContentLength(5)
        );
    }

    fn setup_non_allow_all_scb_proxy(
        up_addr: std::net::SocketAddr,
        dialed_flag: Arc<AtomicBool>,
    ) -> (Arc<PolicyStore>, GrantStore, EgressProxy) {
        let policies = Arc::new(PolicyStore::new());
        policies
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                expires_at_unix_ms: u64::MAX / 2,
                subnets: SubnetSet::from_strings(&["10.1.2.0/24".to_string()], &[]).unwrap(),
                rules: vec![HostRule {
                    host: "api.example.com".to_string(),
                    rules: vec![],
                }],
                ..PolicySnapshot::default()
            })
            .unwrap();
        let conns = Arc::new(ConnectionRegistry::new());
        let mut proxy = EgressProxy::new(Arc::clone(&policies), None, Arc::clone(&conns)).unwrap();
        proxy.use_dialer(Arc::new(move |_ctx, host, _port| {
            let dialed_flag = Arc::clone(&dialed_flag);
            Box::pin(async move {
                assert_eq!(host, "10.1.2.3");
                dialed_flag.store(true, Ordering::Release);
                let tcp = tokio::net::TcpStream::connect(up_addr).await.unwrap();
                Ok(boxed_stream(tcp))
            })
        }));
        let grants = GrantStore::new();
        let scb = Arc::new(ScbProxy::new(
            grants.clone(),
            Arc::new(guest_sandbox_scb::CertAuthority::generate().unwrap()),
            Arc::new(
                crate::egress::NetUpstreamDialer::with_native_roots(
                    Arc::clone(&policies),
                    Arc::clone(&conns),
                )
                .unwrap(),
            ),
        ));
        proxy.use_scb(
            scb,
            Arc::new(ScbHybridConnections::new()),
            Arc::new(AtomicBool::new(true)),
        );
        (policies, grants, proxy)
    }

    #[tokio::test]
    async fn plaintext_http_non_allow_all_with_scb_pins_admitted_and_refuses_forward() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            if let Ok((mut tcp, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = tcp.read(&mut buf).await;
                let _ = tcp
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        let admitted_ip: IpAddr = "10.1.2.3".parse().unwrap();
        let dialed_admitted = Arc::new(AtomicBool::new(false));
        let (policies, grants, proxy) =
            setup_non_allow_all_scb_proxy(up_addr, Arc::clone(&dialed_admitted));

        let (mut client, mut proxy_side) = tokio::io::duplex(16 * 1024);
        let snap = policies.current();
        let proxy_clone = proxy.clone();
        let task = tokio::spawn(async move {
            let class = classify(&mut proxy_side).await.unwrap();
            let plan = plan_flow(&snap, class.class, &class.host, Some(admitted_ip), 80);
            proxy_clone.execute(proxy_side, class, &plan).await
        });
        client
            .write_all(b"GET /ok HTTP/1.1\r\nHost: evil.example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
        assert!(dialed_admitted.load(Ordering::Acquire));
        task.await.unwrap().unwrap();

        grants
            .set_grants_json(&[serde_json::json!({
                "spec_version": "0.1",
                "grant_id": "g-plain",
                "expires_at": "2099-01-01T00:00:00Z",
                "mode": "inject",
                "profile": {
                    "spec_version": "0.1",
                    "id": "gh",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{ "host": "api.example.com", "port": 80 }]
                },
                "bindings": {
                    "tok": { "secret": { "kind": "inline", "value": "secret-tok" } }
                }
            })])
            .unwrap();

        let (mut client2, mut proxy_side2) = tokio::io::duplex(16 * 1024);
        let snap2 = policies.current();
        let task2 = tokio::spawn(async move {
            let class = classify(&mut proxy_side2).await.unwrap();
            let plan = plan_flow(&snap2, class.class, &class.host, None, 80);
            proxy.execute(proxy_side2, class, &plan).await
        });
        client2
            .write_all(b"GET /secret HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = Vec::new();
        client2.read_to_end(&mut resp2).await.unwrap();
        let resp2_str = String::from_utf8_lossy(&resp2);
        assert!(resp2_str.starts_with("HTTP/1.1 403"));
        assert!(resp2_str.contains("scb_plaintext_refused"));
        task2.await.unwrap().unwrap();
        server_task.abort();
    }

    #[tokio::test]
    async fn stream_chunked_to_rejects_smuggled_trailers_and_accepts_valid_rfc9112_trailer() {
        for bad_stream in [
            // Bare LF smuggling inside trailer
            b"0\r\nX-Foo: a\n\nGET /admin HTTP/1.1\nHost: svc.internal\n\n\r\n\r\n".as_slice(),
            // Bare LF in chunk-size line
            b"1\nX-Evil: 1\r\na\r\n0\r\n\r\n".as_slice(),
            // Non-hex prefix in chunk-size line
            b"+1\r\na\r\n0\r\n\r\n".as_slice(),
            // Malformed trailer missing colon
            b"0\r\nnot-a-header\r\n\r\n".as_slice(),
            // Forbidden framing/routing trailer
            b"0\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"0\r\nHost: evil.example\r\n\r\n".as_slice(),
        ] {
            let mut reader = WireReader::new(std::io::Cursor::new(bad_stream));
            let mut out = Vec::new();
            let err = reader
                .stream_chunked_to(&mut out, false)
                .await
                .expect_err("malformed chunked stream must be rejected");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        }

        let valid = b"5;ext=1\r\nhello\r\n0\r\nX-Checksum: abc123\r\n\r\n";
        let mut reader = WireReader::new(std::io::Cursor::new(&valid[..]));
        let mut out = Vec::new();
        reader.stream_chunked_to(&mut out, false).await.unwrap();
        assert_eq!(out, b"5\r\nhello\r\n0\r\nX-Checksum: abc123\r\n\r\n");
    }

    #[test]
    fn detect_response_body_mode_rejects_conflicting_cl_and_non_final_chunked() {
        // Conflicting Content-Length headers must fail closed.
        let conflicting_cl = vec![
            ("Content-Length".to_string(), "10".to_string()),
            ("Content-Length".to_string(), "20".to_string()),
        ];
        assert!(detect_response_body_mode("GET", 200, &conflicting_cl).is_err());

        // Comma-separated conflicting Content-Length values must fail closed.
        let comma_conflicting_cl = vec![("Content-Length".to_string(), "10, 20".to_string())];
        assert!(detect_response_body_mode("GET", 200, &comma_conflicting_cl).is_err());

        // Identical duplicate Content-Length headers are accepted per RFC 9112 §6.3.
        let identical_cl = vec![
            ("Content-Length".to_string(), "42".to_string()),
            ("Content-Length".to_string(), "42".to_string()),
        ];
        assert_eq!(
            detect_response_body_mode("GET", 200, &identical_cl),
            Ok(BodyMode::ContentLength(42))
        );

        // `chunked` must be the final Transfer-Encoding token (not followed by gzip, etc.).
        let non_final_chunked =
            vec![("Transfer-Encoding".to_string(), "chunked, gzip".to_string())];
        assert!(detect_response_body_mode("GET", 200, &non_final_chunked).is_err());

        // Multiple Transfer-Encoding headers where `chunked` is not final must fail closed.
        let multi_non_final = vec![
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Transfer-Encoding".to_string(), "identity".to_string()),
        ];
        assert!(detect_response_body_mode("GET", 200, &multi_non_final).is_err());

        // `gzip, chunked` has `chunked` as the final token and is accepted.
        let final_chunked = vec![("Transfer-Encoding".to_string(), "gzip, chunked".to_string())];
        assert_eq!(
            detect_response_body_mode("GET", 200, &final_chunked),
            Ok(BodyMode::Chunked)
        );

        // Per RFC 9112 §6.3, Transfer-Encoding: chunked overrides a single
        // Content-Length on responses (the proxy strips Content-Length when forwarding).
        let te_and_cl = vec![
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Content-Length".to_string(), "5".to_string()),
        ];
        assert_eq!(
            detect_response_body_mode("GET", 200, &te_and_cl),
            Ok(BodyMode::Chunked)
        );

        // Duplicate `chunked` tokens or empty Transfer-Encoding must fail closed.
        let dup_chunked = vec![(
            "Transfer-Encoding".to_string(),
            "chunked, chunked".to_string(),
        )];
        assert!(detect_response_body_mode("GET", 200, &dup_chunked).is_err());
        let empty_te = vec![("Transfer-Encoding".to_string(), "  ".to_string())];
        assert!(detect_response_body_mode("GET", 200, &empty_te).is_err());
    }

    struct OneByteReader {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for OneByteReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos >= self.data.len() || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&self.data[self.pos..=self.pos]);
            self.pos += 1;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn read_head_bounded_handles_fragmented_one_byte_reads_linearly() {
        // 1. Terminator split byte-by-byte right across a 3-byte overlap boundary.
        let mut head = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        head.extend(std::iter::repeat_n(b'a', 128 * 1024));
        head.extend_from_slice(b"\r\n\r\nTRAILING");
        let expected_len = head.len() - b"TRAILING".len();

        let mut reader = WireReader::new(OneByteReader {
            data: head.clone(),
            pos: 0,
        });
        let got = reader
            .read_head_bounded(256 * 1024, Some(Duration::from_secs(5)))
            .await
            .expect("1-byte fragmented header should succeed quickly");
        assert_eq!(got.len(), expected_len);
        assert_eq!(got, &head[..expected_len]);

        // 2. Unterminated oversized head fails with TooLarge without quadratic stall.
        let oversized = vec![b'b'; 200 * 1024];
        let mut reader2 = WireReader::new(OneByteReader {
            data: oversized,
            pos: 0,
        });
        let err = reader2
            .read_head_bounded(128 * 1024, Some(Duration::from_secs(5)))
            .await
            .expect_err("oversized fragmented header must fail");
        assert_eq!(err, HeadReadError::TooLarge);
    }

    #[tokio::test]
    async fn passthrough_tcp_terminates_at_lease_deadline_even_without_expiry_thread() {
        let policies = Arc::new(PolicyStore::new());
        let connections = Arc::new(ConnectionRegistry::new());
        let now_ms = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let expires_at_unix_ms = now_ms + 120;
        let snapshot = PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["api.example.com".to_string()],
            expires_at_unix_ms,
            ..PolicySnapshot::default()
        };
        policies.apply(snapshot).expect("apply bounded lease");
        connections.revoke(1);

        let (mut guest_client, guest_proxy) = tokio::io::duplex(4096);
        let (up_proxy, _up_server) = tokio::io::duplex(4096);
        let up_cell = std::sync::Arc::new(std::sync::Mutex::new(Some(up_proxy)));

        let mut proxy =
            EgressProxy::new(Arc::clone(&policies), None, Arc::clone(&connections)).expect("proxy");
        proxy.use_dialer(std::sync::Arc::new(move |_ctx, _host, _port| {
            let cell = std::sync::Arc::clone(&up_cell);
            Box::pin(async move {
                let s = cell.lock().unwrap().take().expect("single dial");
                Ok(Box::new(s) as BoxedAsyncStream)
            })
        }));

        let snap = policies.current();
        let plan = plan_flow(
            &snap,
            crate::egress::FlowClass::Tls,
            "api.example.com",
            None,
            443,
        );
        assert_eq!(plan.step, crate::egress::Step::PassthroughTcp);

        // Never call `connections.expire(1)`: passthrough_tcp must still close on wall-clock expiry.
        tokio::time::timeout(
            Duration::from_secs(2),
            passthrough_tcp(&proxy, guest_proxy, &plan),
        )
        .await
        .expect("passthrough_tcp must enforce lease deadline independently")
        .expect("passthrough_tcp ok");

        let mut probe = [0u8; 8];
        let n = guest_client.read(&mut probe).await.expect("read eof");
        assert_eq!(n, 0);
    }
}
