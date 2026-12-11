//! Pinned L4 stream handoff wire framing between a TCP/net stack and
//! [`crate::ScbProxy`].

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::error::{ErrorCode, ScbError};
use crate::types::{is_valid_concrete_host, normalize_host};

/// Supported L4 handoff wire protocol version (`1`).
pub const HANDOFF_PROTOCOL_VERSION: u8 = 1;

/// Maximum byte length allowed for a single newline-delimited JSON [`HandoffHeader`].
pub const HANDOFF_HEADER_MAX_BYTES: usize = 4096;

/// Single-line JSON prelude written once at the start of an intercepted TCP
/// stream handed off over a `0600` host Unix socket to [`crate::ScbProxy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffHeader {
    /// Wire protocol version; must equal [`HANDOFF_PROTOCOL_VERSION`] (`1`).
    pub version: u8,
    /// Normalized destination DNS hostname or IP literal.
    pub host: String,
    /// Destination TCP port (`1..=65535`).
    pub port: u16,
    /// `true` when the handed-off guest stream begins with a TLS `ClientHello`.
    pub is_tls: bool,
}

impl HandoffHeader {
    /// Validates version, normalized non-empty host, and nonzero port.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if any header invariant is violated.
    pub fn validate_and_normalize(&mut self) -> Result<(), ScbError> {
        if self.version != HANDOFF_PROTOCOL_VERSION {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("unsupported handoff header version {}", self.version),
            ));
        }
        if self.port == 0 {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "handoff header port must be nonzero",
            ));
        }
        if self.host.contains('/')
            || self.host.contains('@')
            || self
                .host
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "handoff header host contains invalid characters",
            ));
        }
        self.host = normalize_host(&self.host);
        if !is_valid_concrete_host(&self.host) {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "handoff header host must be a valid hostname or IP literal",
            ));
        }
        Ok(())
    }
}

/// Reads and validates a single newline-delimited JSON [`HandoffHeader`] from
/// `reader` without over-consuming trailing TLS/HTTP stream bytes held in the
/// same [`AsyncBufRead`] buffer.
///
/// # Errors
/// Returns [`ErrorCode::UpstreamFailed`] on EOF, headers exceeding
/// [`HANDOFF_HEADER_MAX_BYTES`], invalid JSON, or header validation failures.
pub async fn read_handoff_header<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<HandoffHeader, ScbError> {
    let mut line = Vec::with_capacity(128);
    loop {
        let buf = reader.fill_buf().await.map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed reading L4 handoff header: {err}"),
            )
        })?;
        if buf.is_empty() {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "unexpected EOF before L4 handoff header newline",
            ));
        }
        if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if line.len() + take > HANDOFF_HEADER_MAX_BYTES {
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    "L4 handoff header exceeds maximum size",
                ));
            }
            line.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        }
        let avail = buf.len();
        if line.len() + avail > HANDOFF_HEADER_MAX_BYTES {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "L4 handoff header exceeds maximum size",
            ));
        }
        line.extend_from_slice(buf);
        reader.consume(avail);
    }

    let mut header: HandoffHeader = serde_json::from_slice(&line).map_err(|err| {
        ScbError::new(
            ErrorCode::UpstreamFailed,
            format!("invalid JSON in L4 handoff header: {err}"),
        )
    })?;
    header.validate_and_normalize()?;
    Ok(header)
}

/// Validates and writes a newline-delimited JSON [`HandoffHeader`] to `writer`.
///
/// # Errors
/// Returns [`ErrorCode::UpstreamFailed`] if the header is invalid or exceeds
/// [`HANDOFF_HEADER_MAX_BYTES`], or on write failure.
pub async fn write_handoff_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &HandoffHeader,
) -> Result<(), ScbError> {
    let mut normalized = header.clone();
    normalized.validate_and_normalize()?;
    let mut payload = serde_json::to_vec(&normalized).map_err(|err| {
        ScbError::new(
            ErrorCode::UpstreamFailed,
            format!("failed serializing L4 handoff header: {err}"),
        )
    })?;
    payload.push(b'\n');
    if payload.len() > HANDOFF_HEADER_MAX_BYTES {
        return Err(ScbError::new(
            ErrorCode::UpstreamFailed,
            "L4 handoff header exceeds maximum size",
        ));
    }
    writer.write_all(&payload).await.map_err(|err| {
        ScbError::new(
            ErrorCode::UpstreamFailed,
            format!("failed writing L4 handoff header: {err}"),
        )
    })?;
    writer.flush().await.map_err(|err| {
        ScbError::new(
            ErrorCode::UpstreamFailed,
            format!("failed flushing L4 handoff header: {err}"),
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, BufReader};

    use super::*;

    #[tokio::test]
    async fn handoff_header_round_trip_preserves_trailing_stream_bytes() {
        let (mut client, server) = tokio::io::duplex(8192);
        let hdr = HandoffHeader {
            version: HANDOFF_PROTOCOL_VERSION,
            host: "API.Example.Test.".to_owned(),
            port: 443,
            is_tls: true,
        };
        write_handoff_header(&mut client, &hdr).await.unwrap();
        let trailing = b"\x16\x03\x01\x00\x05hello";
        client.write_all(trailing).await.unwrap();
        drop(client);

        let mut reader = BufReader::new(server);
        let parsed = read_handoff_header(&mut reader).await.unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.host, "api.example.test");
        assert_eq!(parsed.port, 443);
        assert!(parsed.is_tls);

        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, trailing);
    }

    #[tokio::test]
    async fn handoff_header_rejects_oversized_wrong_version_and_zero_port() {
        let oversized = format!(
            "{{\"version\":1,\"host\":\"{}\",\"port\":443,\"is_tls\":true}}\n",
            "a".repeat(5000)
        );
        let mut r1 = BufReader::new(oversized.as_bytes());
        assert_eq!(
            read_handoff_header(&mut r1).await.unwrap_err().code,
            ErrorCode::UpstreamFailed
        );

        let bad_ver =
            br#"{"version":2,"host":"api.example.test","port":443,"is_tls":true}"#.to_vec();
        let mut bad_ver_nl = bad_ver;
        bad_ver_nl.push(b'\n');
        let mut r2 = BufReader::new(bad_ver_nl.as_slice());
        assert_eq!(
            read_handoff_header(&mut r2).await.unwrap_err().code,
            ErrorCode::UpstreamFailed
        );

        let mut zero_port =
            br#"{"version":1,"host":"api.example.test","port":0,"is_tls":false}"#.to_vec();
        zero_port.push(b'\n');
        let mut r3 = BufReader::new(zero_port.as_slice());
        assert_eq!(
            read_handoff_header(&mut r3).await.unwrap_err().code,
            ErrorCode::UpstreamFailed
        );
    }
}
