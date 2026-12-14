//! Shared HTTP/1.x response head, `1xx` forwarding, `101` upgrade validation, and
//! `BodyMode` streaming relay used by both plaintext passthrough and TLS MITM.

use crate::egress::passthrough::{
    detect_response_body_mode, header_first_ci, parse_response_head, serialize_response_head,
    strip_hop_by_hop_vec, BodyMode, ParsedResponseHead, WireReader,
};
use crate::egress::MAX_UPSTREAM_RESPONSE_HEADER_BYTES;
use crate::error::{NetError, NetResult};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Controls whether the guest connection stays alive or closes after a non-upgrade response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GuestCloseMode {
    /// Keep the guest connection open unless the response is EOF-delimited.
    KeepAliveIfFramed,
    /// Emit `Connection: close` without shutting down `guest_wr` (caller owns shutdown).
    Close,
    /// Emit `Connection: close` and shut down `guest_wr` after flushing.
    CloseAndShutdown,
}

/// Options controlling how [`relay_http_response`] frames, flushes, and terminates
/// a forwarded HTTP/1.x response.
pub(crate) struct HttpResponseRelayOptions<'a> {
    /// Original request method (used to determine bodyless `HEAD` responses).
    pub req_method: &'a str,
    /// Original request headers (used to validate `101 Switching Protocols` `Upgrade`).
    pub req_headers: &'a [(String, String)],
    /// Whether the request contained a valid `Connection: upgrade` + `Upgrade` pair.
    pub upgrade: bool,
    /// How to handle guest connection persistence and shutdown on response completion.
    pub close_mode: GuestCloseMode,
    /// Optional timeout for reading each upstream response head (`None` for local services).
    pub header_timeout: Option<Duration>,
    /// Flush after writing the response head and after each body chunk (local service streaming).
    pub flush_each: bool,
    /// Optional latch flipped to `true` immediately before writing the final response head
    /// (or `101` head) to `guest_wr`, so callers know whether an error occurred before or after
    /// response headers were committed to the guest.
    pub headers_sent: Option<&'a AtomicBool>,
}

/// Outcome of [`relay_http_response`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HttpResponseRelayOutcome {
    /// Non-upgrade response headers and body have been forwarded and flushed.
    Completed {
        /// Whether the guest connection can remain open for another HTTP/1.x request.
        keep_alive: bool,
    },
    /// Validated `101 Switching Protocols` response head has been forwarded and flushed;
    /// callers should now splice the remaining reader/writer streams bidirectionally.
    Upgraded,
}

/// Reads upstream HTTP/1.x response head(s) (forwarding intermediate `1xx` responses other
/// than `101`), validates any `101 Switching Protocols` upgrade against the request, and
/// otherwise normalizes framing headers and streams the response body to `guest_wr`.
pub(crate) async fn relay_http_response<R, W>(
    up_reader: &mut WireReader<R>,
    guest_wr: &mut W,
    opts: HttpResponseRelayOptions<'_>,
) -> NetResult<HttpResponseRelayOutcome>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (raw_resp_head, parsed_resp) =
        read_final_response_head(up_reader, guest_wr, opts.header_timeout).await?;

    if parsed_resp.status == 101 {
        let req_upgrade = header_first_ci(opts.req_headers, "upgrade").unwrap_or("");
        let resp_upgrade = header_first_ci(&parsed_resp.headers, "upgrade").unwrap_or("");
        if !opts.upgrade
            || req_upgrade.is_empty()
            || !req_upgrade.eq_ignore_ascii_case(resp_upgrade)
        {
            return Err(NetError::Backend(
                "egress: upstream upgrade does not match the request".to_string(),
            ));
        }
        if let Some(flag) = opts.headers_sent {
            flag.store(true, Ordering::Release);
        }
        write_and_flush(guest_wr, &raw_resp_head).await?;
        return Ok(HttpResponseRelayOutcome::Upgraded);
    }

    let resp_body_mode =
        detect_response_body_mode(opts.req_method, parsed_resp.status, &parsed_resp.headers)
            .map_err(|()| {
                NetError::Backend("egress: malformed upstream response framing".to_string())
            })?;
    let close_guest = opts.close_mode != GuestCloseMode::KeepAliveIfFramed
        || matches!(resp_body_mode, BodyMode::UntilEof);

    let mut resp_headers = parsed_resp.headers;
    strip_hop_by_hop_vec(&mut resp_headers, false);
    resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("connection"));
    if resp_body_mode == BodyMode::Chunked {
        resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
        resp_headers.push(("Transfer-Encoding".to_string(), "chunked".to_string()));
    }
    if close_guest {
        resp_headers.push(("Connection".to_string(), "close".to_string()));
    }

    let head_bytes = serialize_response_head(
        parsed_resp.version,
        parsed_resp.status,
        &parsed_resp.reason,
        &resp_headers,
    );
    if let Some(flag) = opts.headers_sent {
        flag.store(true, Ordering::Release);
    }
    guest_wr
        .write_all(&head_bytes)
        .await
        .map_err(|err| NetError::Backend(format!("egress: guest response write failed: {err}")))?;
    if opts.flush_each {
        guest_wr.flush().await.map_err(|err| {
            NetError::Backend(format!("egress: guest response write failed: {err}"))
        })?;
    }

    let body_res = match resp_body_mode {
        BodyMode::None => Ok(()),
        BodyMode::ContentLength(len) => {
            Box::pin(up_reader.stream_exact_to(guest_wr, len, opts.flush_each)).await
        }
        BodyMode::Chunked => Box::pin(up_reader.stream_chunked_to(guest_wr, opts.flush_each)).await,
        BodyMode::UntilEof => {
            Box::pin(up_reader.stream_until_eof_to(guest_wr, opts.flush_each)).await
        }
    };
    body_res
        .map_err(|err| NetError::Backend(format!("egress: guest response write failed: {err}")))?;
    guest_wr
        .flush()
        .await
        .map_err(|err| NetError::Backend(format!("egress: guest response write failed: {err}")))?;
    if opts.close_mode == GuestCloseMode::CloseAndShutdown {
        guest_wr.shutdown().await.map_err(|err| {
            NetError::Backend(format!("egress: guest response write failed: {err}"))
        })?;
    }

    Ok(HttpResponseRelayOutcome::Completed {
        keep_alive: !close_guest,
    })
}

async fn read_final_response_head<R, W>(
    up_reader: &mut WireReader<R>,
    guest_wr: &mut W,
    header_timeout: Option<Duration>,
) -> NetResult<(Vec<u8>, ParsedResponseHead)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut remaining_hdr = MAX_UPSTREAM_RESPONSE_HEADER_BYTES;
    loop {
        let raw_head = up_reader
            .read_head_bounded(remaining_hdr, header_timeout)
            .await
            .map_err(|_| NetError::Backend("egress: upstream response parse failed".to_string()))?;
        remaining_hdr = remaining_hdr.saturating_sub(raw_head.len());
        let parsed = parse_response_head(&raw_head).ok_or_else(|| {
            NetError::Backend("egress: upstream response parse failed".to_string())
        })?;

        if (100..200).contains(&parsed.status) && parsed.status != 101 {
            write_and_flush(guest_wr, &raw_head).await?;
            continue;
        }
        return Ok((raw_head, parsed));
    }
}

async fn write_and_flush<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> NetResult<()> {
    writer
        .write_all(bytes)
        .await
        .map_err(|err| NetError::Backend(format!("egress: guest response write failed: {err}")))?;
    writer
        .flush()
        .await
        .map_err(|err| NetError::Backend(format!("egress: guest response write failed: {err}")))
}
