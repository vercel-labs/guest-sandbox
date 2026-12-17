//! Stage A flow classification: TLS `ClientHello` SNI and bounded HTTP/1.x request extraction.

use crate::policy::valid_token;
use http::Version;
use std::fmt;
use std::net::IpAddr;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Maximum TLS record payload length accepted during Stage A.
pub const MAX_TLS_RECORD: usize = 18 * 1024;

/// Maximum assembled TLS `ClientHello` handshake length.
pub const MAX_CLIENT_HELLO: usize = 256 * 1024;

/// Maximum prefix peek window used to recognize HTTP/1.x methods.
pub const MAX_HTTP_HEADER_PEEK: usize = 16;

/// Maximum HTTP/1.x request head size during Stage A classification (`64 KiB`).
pub const MAX_HTTP_HEADER: usize = 64 * 1024;

/// Fixed opaque error message returned when a guest HTTP/1.x request cannot be parsed,
/// preventing query-string credentials or headers from appearing in logs.
pub const ERR_HTTP_REQUEST_UNPARSEABLE: &str = "egress: guest HTTP request could not be parsed";

/// Transport identity inferred from the first bytes sent by the guest.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum FlowClass {
    /// Neither a TLS `ClientHello` nor an HTTP/1.x request line.
    #[default]
    Unclassified,
    /// Begins with a TLS handshake `ClientHello` (`0x16`).
    Tls,
    /// Begins with an HTTP/1.x request line.
    Http,
}

impl FlowClass {
    /// Returns the wire/log name of this flow class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unclassified => "unclassified",
            Self::Tls => "tls",
            Self::Http => "http",
        }
    }
}

impl fmt::Display for FlowClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed HTTP/1.x request head captured during Stage A classification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassifiedHttpRequest {
    /// HTTP method (uppercase ASCII token).
    pub method: String,
    /// Raw request-target as sent on the wire.
    pub raw_target: String,
    /// HTTP/1.x protocol version (`HTTP/1.0` or `HTTP/1.1`).
    pub version: Version,
    /// Raw `Host` header (or URI authority) value.
    pub host_header: String,
    /// Ordered headers (preserving original header names and values), excluding `Host`?
    /// Stored in full wire order including `Host` for faithful passthrough reconstruction.
    pub headers: Vec<(String, String)>,
    /// Any bytes already read from the guest stream past `\r\n\r\n` (body or pipelined bytes).
    pub body_overread: Vec<u8>,
}

/// Result of Stage A flow classification, including ALL raw bytes consumed from the guest
/// stream in `prefix`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Classification {
    /// Classified transport class.
    pub class: FlowClass,
    /// Extracted host identity (TLS SNI or HTTP Host hostname), empty if unclassified.
    pub host: String,
    /// Exact raw bytes consumed from the guest stream during classification.
    pub prefix: Vec<u8>,
    /// Parsed HTTP/1.x request metadata when `class == FlowClass::Http`.
    pub http_request: Option<ClassifiedHttpRequest>,
}

/// Errors produced during Stage A classification.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ClassifyError {
    /// Underlying stream read error before classification completed.
    #[error("classify guest stream: {0}")]
    Io(String),

    /// Malformed or unsupported TLS `ClientHello` / missing SNI.
    #[error("{0}")]
    Tls(String),

    /// Malformed, oversized (`> 64 KiB`), `CONNECT`, or hostless HTTP/1.x request.
    /// Always formats to a fixed opaque string so query credentials never leak.
    #[error("{ERR_HTTP_REQUEST_UNPARSEABLE}")]
    HttpUnparseable,
}

/// Reads the minimum prefix needed from `stream` to classify one guest TCP flow.
///
/// Captures EVERY consumed byte into [`Classification::prefix`] (including request line,
/// headers, `\r\n\r\n`, and any over-read body/pipelined bytes for HTTP, or the full
/// `ClientHello` records for TLS, or peeked bytes for unclassified traffic) so downstream
/// handlers can replay `prefix` losslessly via `PrefixedStream`.
pub async fn classify<S>(stream: &mut S) -> Result<Classification, ClassifyError>
where
    S: AsyncRead + Unpin,
{
    classify_impl(stream, None).await
}

/// Variant of [`classify`] that permits an empty TLS SNI when `dest_ip` is an IP address
/// (clients connecting to HTTPS IP literals omit SNI per RFC 6066 §3).
pub async fn classify_with_dest<S>(
    stream: &mut S,
    dest_ip: Option<IpAddr>,
) -> Result<Classification, ClassifyError>
where
    S: AsyncRead + Unpin,
{
    classify_impl(stream, dest_ip).await
}

async fn classify_impl<S>(
    stream: &mut S,
    dest_ip: Option<IpAddr>,
) -> Result<Classification, ClassifyError>
where
    S: AsyncRead + Unpin,
{
    let mut prefix = Vec::new();
    let mut first = [0u8; 1];
    stream
        .read_exact(&mut first)
        .await
        .map_err(|err| ClassifyError::Io(err.to_string()))?;
    prefix.push(first[0]);

    if first[0] == 0x16 {
        let host = read_tls_client_hello(stream, &mut prefix, dest_ip).await?;
        return Ok(Classification {
            class: FlowClass::Tls,
            host,
            prefix,
            http_request: None,
        });
    }

    if first[0].is_ascii_uppercase() || matches!(first[0], b'\r' | b'\n') {
        return classify_potential_http(stream, prefix).await;
    }

    Ok(Classification {
        class: FlowClass::Unclassified,
        host: String::new(),
        prefix,
        http_request: None,
    })
}

async fn read_tls_client_hello<S>(
    stream: &mut S,
    prefix: &mut Vec<u8>,
    dest_ip: Option<IpAddr>,
) -> Result<String, ClassifyError>
where
    S: AsyncRead + Unpin,
{
    let mut handshake = Vec::new();
    let mut first_record = true;

    loop {
        let mut header = [0u8; 5];
        if first_record {
            first_record = false;
            header[0] = 0x16;
            stream
                .read_exact(&mut header[1..5])
                .await
                .map_err(|err| ClassifyError::Tls(format!("read TLS record header: {err}")))?;
            prefix.extend_from_slice(&header[1..5]);
        } else {
            stream
                .read_exact(&mut header)
                .await
                .map_err(|err| ClassifyError::Tls(format!("read TLS record header: {err}")))?;
            prefix.extend_from_slice(&header);
            if header[0] != 0x16 {
                return Err(ClassifyError::Tls(
                    "first TLS record is not a handshake".to_string(),
                ));
            }
        }

        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if length == 0 || length > MAX_TLS_RECORD {
            return Err(ClassifyError::Tls(format!(
                "invalid TLS record length {length}"
            )));
        }

        let start = prefix.len();
        prefix.resize(start + length, 0);
        stream
            .read_exact(&mut prefix[start..start + length])
            .await
            .map_err(|err| ClassifyError::Tls(format!("read TLS record body: {err}")))?;
        handshake.extend_from_slice(&prefix[start..start + length]);

        if handshake.len() > MAX_CLIENT_HELLO {
            return Err(ClassifyError::Tls(
                "TLS ClientHello exceeds limit".to_string(),
            ));
        }
        if handshake.len() < 4 {
            continue;
        }
        if handshake[0] != 0x01 {
            return Err(ClassifyError::Tls(
                "first TLS handshake is not ClientHello".to_string(),
            ));
        }
        let hello_len = ((handshake[1] as usize) << 16)
            | ((handshake[2] as usize) << 8)
            | (handshake[3] as usize);
        if hello_len > MAX_CLIENT_HELLO - 4 {
            return Err(ClassifyError::Tls(
                "TLS ClientHello exceeds limit".to_string(),
            ));
        }
        if handshake.len() < hello_len + 4 {
            continue;
        }
        return client_hello_sni(&handshake[4..hello_len + 4], dest_ip);
    }
}

fn client_hello_sni(hello: &[u8], dest_ip: Option<IpAddr>) -> Result<String, ClassifyError> {
    // legacy_version (2) + random (32)
    if hello.len() < 34 {
        return Err(ClassifyError::Tls("truncated TLS ClientHello".to_string()));
    }
    let mut offset = 34usize;
    if offset >= hello.len() {
        return Err(ClassifyError::Tls("truncated TLS session id".to_string()));
    }
    let session_len = usize::from(hello[offset]);
    offset += 1 + session_len;
    if offset + 2 > hello.len() {
        return Err(ClassifyError::Tls(
            "truncated TLS cipher suites".to_string(),
        ));
    }
    let cipher_len = usize::from(u16::from_be_bytes([hello[offset], hello[offset + 1]]));
    offset += 2 + cipher_len;
    if offset >= hello.len() {
        return Err(ClassifyError::Tls(
            "truncated TLS compression methods".to_string(),
        ));
    }
    let comp_len = usize::from(hello[offset]);
    offset += 1 + comp_len;
    if offset + 2 > hello.len() {
        return dest_ip.map_or_else(
            || {
                Err(ClassifyError::Tls(
                    "TLS ClientHello has no extensions".to_string(),
                ))
            },
            |ip| Ok(ip.to_string()),
        );
    }
    let ext_len = usize::from(u16::from_be_bytes([hello[offset], hello[offset + 1]]));
    offset += 2;
    if offset + ext_len > hello.len() {
        return Err(ClassifyError::Tls("truncated TLS extensions".to_string()));
    }
    let end = offset + ext_len;
    while offset + 4 <= end {
        let ext_type = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
        let len = usize::from(u16::from_be_bytes([hello[offset + 2], hello[offset + 3]]));
        offset += 4;
        if offset + len > end {
            return Err(ClassifyError::Tls("truncated TLS extension".to_string()));
        }
        if ext_type == 0 {
            return parse_server_name_extension(&hello[offset..offset + len], dest_ip);
        }
        offset += len;
    }
    dest_ip.map_or_else(
        || {
            Err(ClassifyError::Tls(
                "TLS ClientHello is missing SNI".to_string(),
            ))
        },
        |ip| Ok(ip.to_string()),
    )
}

fn parse_server_name_extension(
    ext: &[u8],
    dest_ip: Option<IpAddr>,
) -> Result<String, ClassifyError> {
    if ext.len() < 2 {
        return Err(ClassifyError::Tls(
            "truncated TLS server-name list".to_string(),
        ));
    }
    let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
    if list_len != ext.len() - 2 {
        return Err(ClassifyError::Tls(
            "malformed TLS server-name list".to_string(),
        ));
    }
    let mut offset = 2usize;
    while offset + 3 <= ext.len() {
        let name_type = ext[offset];
        let name_len = usize::from(u16::from_be_bytes([ext[offset + 1], ext[offset + 2]]));
        offset += 3;
        if offset + name_len > ext.len() {
            return Err(ClassifyError::Tls("truncated TLS server name".to_string()));
        }
        if name_type == 0 {
            let name = std::str::from_utf8(&ext[offset..offset + name_len])
                .map_err(|_| ClassifyError::Tls("malformed TLS server name".to_string()))?;
            if name.is_empty()
                || name
                    .bytes()
                    .any(|b| matches!(b, 0 | b' ' | b'/' | b'\\' | b'\t' | b'\r' | b'\n'))
            {
                return Err(ClassifyError::Tls("malformed TLS server name".to_string()));
            }
            return Ok(name.to_owned());
        }
        offset += name_len;
    }
    dest_ip.map_or_else(
        || {
            Err(ClassifyError::Tls(
                "TLS ClientHello has no host_name entry".to_string(),
            ))
        },
        |ip| Ok(ip.to_string()),
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum MethodScan {
    Pending,
    Http,
    NotHttp,
}

fn check_http_method_prefix(prefix: &[u8]) -> MethodScan {
    let leading_eol = prefix
        .iter()
        .take(8)
        .take_while(|&&b| b == b'\r' || b == b'\n')
        .count();
    let rest = &prefix[leading_eol..];
    let limit = rest.len().min(MAX_HTTP_HEADER_PEEK);
    for (idx, &byte) in rest[..limit].iter().enumerate() {
        if byte == b' ' {
            return if (3..=10).contains(&idx) {
                MethodScan::Http
            } else {
                MethodScan::NotHttp
            };
        }
        if !byte.is_ascii_uppercase() {
            return MethodScan::NotHttp;
        }
        if idx >= 10 {
            return MethodScan::NotHttp;
        }
    }
    if limit >= MAX_HTTP_HEADER_PEEK {
        MethodScan::NotHttp
    } else {
        MethodScan::Pending
    }
}

async fn classify_potential_http<S>(
    stream: &mut S,
    mut prefix: Vec<u8>,
) -> Result<Classification, ClassifyError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = [0u8; 4096];
    loop {
        match check_http_method_prefix(&prefix) {
            MethodScan::Http => break,
            MethodScan::NotHttp => {
                return Ok(Classification {
                    class: FlowClass::Unclassified,
                    host: String::new(),
                    prefix,
                    http_request: None,
                });
            }
            MethodScan::Pending => {
                let n = stream
                    .read(&mut buf)
                    .await
                    .map_err(|err| ClassifyError::Io(err.to_string()))?;
                if n == 0 {
                    return Ok(Classification {
                        class: FlowClass::Unclassified,
                        host: String::new(),
                        prefix,
                        http_request: None,
                    });
                }
                prefix.extend_from_slice(&buf[..n]);
            }
        }
    }

    let leading_eol = prefix
        .iter()
        .take(8)
        .take_while(|&&b| b == b'\r' || b == b'\n')
        .count();
    let mut scanned_len = 0usize;
    let head_end = loop {
        let search_slice = &prefix[leading_eol..];
        let search_start = scanned_len.saturating_sub(3);
        if let Some(rel_pos) = find_header_terminator(&search_slice[search_start..]) {
            let total_pos = leading_eol + search_start + rel_pos;
            if total_pos > MAX_HTTP_HEADER {
                return Err(ClassifyError::HttpUnparseable);
            }
            break total_pos;
        }
        scanned_len = search_slice.len();
        if prefix.len() >= MAX_HTTP_HEADER {
            return Err(ClassifyError::HttpUnparseable);
        }
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|_| ClassifyError::HttpUnparseable)?;
        if n == 0 {
            return Err(ClassifyError::HttpUnparseable);
        }
        prefix.extend_from_slice(&buf[..n]);
    };

    let body_overread = prefix[head_end..].to_vec();
    let parsed = parse_http1_head(&prefix[..head_end], body_overread)
        .ok_or(ClassifyError::HttpUnparseable)?;
    let host = extract_hostname(&parsed.host_header).ok_or(ClassifyError::HttpUnparseable)?;

    Ok(Classification {
        class: FlowClass::Http,
        host,
        prefix,
        http_request: Some(parsed),
    })
}

pub(crate) fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn parse_http1_head(head: &[u8], body_overread: Vec<u8>) -> Option<ClassifiedHttpRequest> {
    let head_str = std::str::from_utf8(head).ok()?;
    let head_str = head_str.trim_start_matches(['\r', '\n']);
    let trimmed = head_str.strip_suffix("\r\n\r\n")?;
    let mut lines = trimmed.split("\r\n");
    let request_line = lines.next()?;
    if request_line.contains('\n') || request_line.contains('\r') || request_line.contains('\0') {
        return None;
    }

    let mut parts = request_line.split(' ');
    let method = parts.next()?;
    let raw_target = parts.next()?;
    let version_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    if !valid_token(method) || method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    if raw_target.is_empty()
        || raw_target
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ')
    {
        return None;
    }
    let version = match version_str {
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/1.0" => Version::HTTP_10,
        _ => return None,
    };

    let mut headers = Vec::new();
    let mut host_headers = Vec::new();
    for line in lines {
        if line.is_empty() || line.contains('\n') || line.contains('\r') || line.contains('\0') {
            return None;
        }
        let (name, raw_val) = line.split_once(':')?;
        if !valid_token(name) {
            return None;
        }
        let val = raw_val.trim();
        if name.eq_ignore_ascii_case("host") {
            host_headers.push(val.to_owned());
        }
        headers.push((name.to_owned(), val.to_owned()));
    }

    if host_headers.len() > 1 {
        return None;
    }
    let uri_authority = extract_uri_authority(raw_target);
    let host_header = match host_headers.into_iter().next() {
        Some(h) if !h.is_empty() => {
            if let Some(uri_auth) = uri_authority {
                let uri_host = extract_hostname(uri_auth)?;
                let hdr_host = extract_hostname(&h)?;
                if !uri_host.eq_ignore_ascii_case(&hdr_host) {
                    return None;
                }
            }
            h
        }
        Some(_) => return None,
        None => uri_authority?.to_owned(),
    };

    Some(ClassifiedHttpRequest {
        method: method.to_owned(),
        raw_target: raw_target.to_owned(),
        version,
        host_header,
        headers,
        body_overread,
    })
}

pub(crate) fn extract_uri_scheme(target: &str) -> Option<&str> {
    if target
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        Some(&target[..5])
    } else if target
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        Some(&target[..4])
    } else {
        None
    }
}

pub(crate) fn extract_uri_authority(target: &str) -> Option<&str> {
    let rest = if target
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        &target[7..]
    } else if target
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        &target[8..]
    } else {
        return None;
    };
    let authority = match rest.find(['/', '?']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') {
        None
    } else {
        Some(authority)
    }
}

/// Extracts a DNS name or IP literal from an HTTP `Host` authority.
#[must_use]
pub fn extract_hostname(authority: &str) -> Option<String> {
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if host.is_empty() {
            return None;
        }
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        return Some(host.to_owned());
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return None;
        }
        if !port_str.is_empty() && !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some(host.to_owned());
    }
    Some(authority.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn classify_http_captures_raw_prefix_and_hides_malformed_request_line() {
        let raw = b"GET /?token=secret HTTP/1.1 extra\r\nHost: api.github.com\r\n\r\n";
        let mut cursor = Cursor::new(&raw[..]);
        let err = classify(&mut cursor).await.unwrap_err();
        assert_eq!(err, ClassifyError::HttpUnparseable);
        assert!(!err.to_string().contains("secret"));

        let valid = b"POST /v1/models/a%2Fb?k=v HTTP/1.1\r\nHost: api.example.com:8443\r\nContent-Length: 4\r\n\r\nbody";
        let mut cursor = Cursor::new(&valid[..]);
        let classified = classify(&mut cursor).await.unwrap();
        assert_eq!(classified.class, FlowClass::Http);
        assert_eq!(classified.host, "api.example.com");
        assert_eq!(classified.prefix, valid);
        let req = classified.http_request.unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.raw_target, "/v1/models/a%2Fb?k=v");
        assert_eq!(req.body_overread, b"body");
    }

    #[tokio::test]
    async fn classify_rejects_connect_and_preserves_unclassified_prefix() {
        let connect = b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n";
        let mut cursor = Cursor::new(&connect[..]);
        assert_eq!(
            classify(&mut cursor).await.unwrap_err(),
            ClassifyError::HttpUnparseable
        );

        let ssh = b"SSH-2.0-OpenSSH_9.0\r\n";
        let mut cursor = Cursor::new(&ssh[..]);
        let classified = classify(&mut cursor).await.unwrap();
        assert_eq!(classified.class, FlowClass::Unclassified);
        assert!(classified.prefix.starts_with(b"SSH-"));
    }

    #[tokio::test]
    async fn classify_fragmented_tls_client_hello() {
        // Construct a minimal valid TLS 1.2 ClientHello with SNI "api.example.com" split across 2 records.
        let sni_host = b"api.example.com";
        let mut sni_ext = Vec::new();
        let entry_len = u16::try_from(1 + 2 + sni_host.len()).unwrap();
        sni_ext.extend_from_slice(&entry_len.to_be_bytes());
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&u16::try_from(sni_host.len()).unwrap().to_be_bytes());
        sni_ext.extend_from_slice(sni_host);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes()); // server_name ext type
        exts.extend_from_slice(&u16::try_from(sni_ext.len()).unwrap().to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        hello_body.extend_from_slice(&[0u8; 32]); // random
        hello_body.push(0); // session_id len
        hello_body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        hello_body.extend_from_slice(&[0x13, 0x01]);
        hello_body.push(1); // compression len
        hello_body.push(0); // null compression
        hello_body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
        hello_body.extend_from_slice(&exts);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let hlen = hello_body.len();
        handshake.push(u8::try_from((hlen >> 16) & 0xff).unwrap());
        handshake.push(u8::try_from((hlen >> 8) & 0xff).unwrap());
        handshake.push(u8::try_from(hlen & 0xff).unwrap());
        handshake.extend_from_slice(&hello_body);

        let split = 10;
        let mut wire = Vec::new();
        for chunk in [&handshake[..split], &handshake[split..]] {
            wire.push(0x16);
            wire.extend_from_slice(&[0x03, 0x01]);
            wire.extend_from_slice(&u16::try_from(chunk.len()).unwrap().to_be_bytes());
            wire.extend_from_slice(chunk);
        }

        let mut cursor = Cursor::new(&wire[..]);
        let classified = classify(&mut cursor).await.unwrap();
        assert_eq!(classified.class, FlowClass::Tls);
        assert_eq!(classified.host, "api.example.com");
        assert_eq!(classified.prefix, wire);
    }

    #[tokio::test]
    async fn classify_rejects_mismatched_absolute_uri_authority() {
        let req = b"GET http://evil.example.com/steal HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let mut cursor = Cursor::new(&req[..]);
        assert_eq!(
            classify(&mut cursor).await.unwrap_err(),
            ClassifyError::HttpUnparseable
        );
    }

    #[tokio::test]
    async fn classify_accepts_leading_crlf_http_and_empty_sni_ip_literal_with_dest() {
        let req = b"\r\n\r\nGET /ok HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let mut cursor = Cursor::new(&req[..]);
        let classified = classify(&mut cursor).await.unwrap();
        assert_eq!(classified.class, FlowClass::Http);
        assert_eq!(classified.host, "api.example.com");

        // Construct a minimal valid TLS 1.2 ClientHello with NO SNI extension.
        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]);
        hello_body.extend_from_slice(&[0u8; 32]);
        hello_body.push(0); // session_id len
        hello_body.extend_from_slice(&2u16.to_be_bytes());
        hello_body.extend_from_slice(&[0x13, 0x01]);
        hello_body.push(1); // compression len
        hello_body.push(0);
        hello_body.extend_from_slice(&0u16.to_be_bytes()); // extensions len = 0

        let mut handshake = Vec::new();
        handshake.push(0x01);
        let hlen = hello_body.len();
        handshake.push(u8::try_from((hlen >> 16) & 0xff).unwrap());
        handshake.push(u8::try_from((hlen >> 8) & 0xff).unwrap());
        handshake.push(u8::try_from(hlen & 0xff).unwrap());
        handshake.extend_from_slice(&hello_body);

        let mut wire = Vec::new();
        wire.push(0x16);
        wire.extend_from_slice(&[0x03, 0x01]);
        wire.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(&handshake);

        // `classify` strictly rejects missing SNI per the Stage A egress contract.
        let mut cursor = Cursor::new(&wire[..]);
        assert!(matches!(
            classify(&mut cursor).await,
            Err(ClassifyError::Tls(_))
        ));

        // `classify_with_dest` falls back to destination IP literal.
        let dest: std::net::IpAddr = "93.184.216.34".parse().unwrap();
        let mut cursor2 = Cursor::new(&wire[..]);
        let with_dest = classify_with_dest(&mut cursor2, Some(dest)).await.unwrap();
        assert_eq!(with_dest.class, FlowClass::Tls);
        assert_eq!(with_dest.host, "93.184.216.34");
    }

    #[tokio::test]
    async fn classify_http_handles_one_byte_fragmented_headers_linearly() {
        struct OneByteStream {
            data: Vec<u8>,
            pos: usize,
        }
        impl AsyncRead for OneByteStream {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.pos >= self.data.len() || buf.remaining() == 0 {
                    return std::task::Poll::Ready(Ok(()));
                }
                buf.put_slice(&self.data[self.pos..=self.pos]);
                self.pos += 1;
                std::task::Poll::Ready(Ok(()))
            }
        }

        let mut req = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: ".to_vec();
        req.extend(std::iter::repeat_n(b'x', 48 * 1024));
        req.extend_from_slice(b"\r\n\r\n");
        let mut stream = OneByteStream { data: req, pos: 0 };
        let classified = classify(&mut stream).await.unwrap();
        assert_eq!(classified.class, FlowClass::Http);
        assert_eq!(classified.host, "api.example.com");
    }
}
