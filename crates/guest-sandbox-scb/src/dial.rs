//! Policy-aware upstream TCP/TLS dialer with SSRF and DNS-rebinding guards.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;

use crate::error::{ErrorCode, ScbError};
use crate::proxy::{BoxedAsyncStream, UpstreamDialer};
use crate::types::{host_pattern_matches, normalize_host};

const DIAL_DNS_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TLS_TIMEOUT: Duration = Duration::from_secs(10);

/// IPv4 or IPv6 network CIDR block used by [`DialPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    /// Canonical masked network address (IPv4-mapped IPv6 addresses are unmapped to IPv4).
    pub addr: IpAddr,
    /// Prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6).
    pub prefix_len: u8,
}

impl IpCidr {
    /// Parses a CIDR string such as `"10.0.0.0/8"`, `"192.168.1.5"`, or `"fd00::/8"`.
    ///
    /// A bare IP without `/prefix` is interpreted as a host CIDR (`/32` or `/128`).
    ///
    /// # Errors
    /// Returns [`ErrorCode::InvalidGrant`] if the IP or prefix length is invalid.
    pub fn parse(raw: &str) -> Result<Self, ScbError> {
        let trimmed = raw.trim();
        let (addr_part, prefix_part) = match trimmed.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (trimmed, None),
        };
        let parsed_ip: IpAddr = addr_part.parse().map_err(|_| {
            ScbError::new(
                ErrorCode::InvalidGrant,
                format!("invalid IP address in CIDR '{raw}'"),
            )
        })?;
        let unmapped = unmap_ip(parsed_ip);
        let max_prefix = match unmapped {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = match prefix_part {
            None => max_prefix,
            Some(p) => {
                let n: u8 = p.parse().map_err(|_| {
                    ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("invalid CIDR prefix length in '{raw}'"),
                    )
                })?;
                if matches!(parsed_ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
                    if !(96..=128).contains(&n) {
                        return Err(ScbError::new(
                            ErrorCode::InvalidGrant,
                            format!("invalid IPv4-mapped CIDR prefix '{raw}'"),
                        ));
                    }
                    n - 96
                } else if n > max_prefix {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("CIDR prefix length out of range in '{raw}'"),
                    ));
                } else {
                    n
                }
            }
        };

        Ok(Self {
            addr: mask_ip(unmapped, prefix_len),
            prefix_len,
        })
    }

    /// Returns whether `ip` (after unmapping IPv4-mapped IPv6) falls inside this CIDR.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let target = unmap_ip(ip);
        match (self.addr, target) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                let mask = v4_mask(self.prefix_len);
                (u32::from(net) & mask) == (u32::from(cand) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                let mask = v6_mask(self.prefix_len);
                (u128::from(net) & mask) == (u128::from(cand) & mask)
            }
            _ => false,
        }
    }
}

/// Destination IP admissibility policy enforced before dialing any upstream socket.
///
/// Enforces outbound address checks so SCB upstream dials cannot be abused for
/// host loopback access, cloud metadata SSRF, or DNS rebinding.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DialPolicy {
    /// Whether destination IPs not matching `allow_cidrs` are allowed when not otherwise denied.
    pub default_allow: bool,
    /// Explicitly permitted CIDR blocks when `default_allow` is `false`.
    pub allow_cidrs: Vec<IpCidr>,
    /// Explicitly denied CIDR blocks (always take precedence over everything else).
    pub deny_cidrs: Vec<IpCidr>,
    /// Whether loopback (`127.0.0.0/8`, `::1`) is permitted unless explicitly denied.
    pub allow_loopback: bool,
    /// Optional host allow-list (`None` = any hostname when `default_allow` is true).
    allowed_hosts: Option<Vec<String>>,
}

impl DialPolicy {
    /// Returns a permissive policy allowing public internet IPs while refusing
    /// loopback, unspecified, link-local metadata, private/reserved, and service VIP ranges.
    #[must_use]
    pub fn allow_all_public() -> Self {
        Self {
            default_allow: true,
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            allow_loopback: false,
            allowed_hosts: None,
        }
    }

    /// Returns a fail-closed policy rejecting all destination IP addresses.
    #[must_use]
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Restricts dialed hostnames to `hosts` (normalized exact or `*.domain` patterns).
    #[must_use]
    pub fn with_allowed_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = Some(hosts.into_iter().map(|h| normalize_host(&h)).collect());
        self
    }

    /// Validates that `host` is permitted by any configured host allow-list.
    ///
    /// # Errors
    /// Returns [`ErrorCode::EndpointDenied`] if `host` is disallowed.
    pub fn check_host(&self, host: &str) -> Result<(), ScbError> {
        let Some(allowed) = self.allowed_hosts.as_deref() else {
            return Ok(());
        };
        let norm = normalize_host(host);
        if allowed.iter().any(|pat| host_pattern_matches(pat, &norm)) {
            return Ok(());
        }
        Err(ScbError::new(
            ErrorCode::EndpointDenied,
            format!("destination host '{norm}' denied by dial policy"),
        ))
    }

    /// Validates that `raw_ip` is permitted by this policy.
    ///
    /// Rules enforced in precedence order:
    /// 1. Explicit `deny_cidrs` always deny.
    /// 2. Unspecified (`0.0.0.0`, `::`) and reserved internal service VIP (`198.18.0.0/15`)
    ///    always deny.
    /// 3. Loopback (`127.0.0.0/8`, `::1`) denies unless `allow_loopback` is `true`.
    /// 4. Explicit `allow_cidrs` override private/non-public restrictions when `default_allow`
    ///    is `false` (or explicitly allow non-public subnets).
    /// 5. Otherwise, all link-local (`169.254.0.0/16`, `fe80::/10`), private RFC 1918, CGNAT,
    ///    ULA (`fc00::/7`), NAT64, multicast, broadcast, and special-purpose ranges are denied.
    ///
    /// # Errors
    /// Returns [`ErrorCode::EndpointDenied`] if `raw_ip` is disallowed.
    pub fn check_ip(&self, raw_ip: IpAddr) -> Result<(), ScbError> {
        let ip = unmap_ip(raw_ip);

        if self.deny_cidrs.iter().any(|cidr| cidr.contains(ip)) {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "destination IP denied by policy",
            ));
        }

        if ip.is_unspecified() || is_service_vip(ip) {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "reserved destination IP is forbidden",
            ));
        }

        if ip.is_loopback() && !self.allow_loopback {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "loopback destination IP refused by policy",
            ));
        }

        if self.allow_cidrs.iter().any(|cidr| cidr.contains(ip)) {
            return Ok(());
        }

        if !self.default_allow {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "destination IP is not in allow_cidrs",
            ));
        }

        if is_link_local(ip) {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "link-local destination IP refused by policy",
            ));
        }

        if is_non_public_reserved(ip) && !(self.allow_loopback && ip.is_loopback()) {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "non-public destination IP refused by policy",
            ));
        }

        Ok(())
    }
}

/// [`UpstreamDialer`] that resolves DNS once, checks EVERY resolved IP against a
/// live [`DialPolicy`], connects directly to the validated socket address (preventing
/// DNS rebinding), and verifies TLS against the original hostname.
#[derive(Clone)]
pub struct PolicyAwareDialer {
    policy: Arc<RwLock<DialPolicy>>,
    tls_config: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for PolicyAwareDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyAwareDialer").finish_non_exhaustive()
    }
}

impl PolicyAwareDialer {
    /// Creates a new [`PolicyAwareDialer`] enforcing `policy` and trusting `roots`.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if `rustls` client setup fails.
    pub fn new(policy: DialPolicy, roots: rustls::RootCertStore) -> Result<Self, ScbError> {
        #[allow(deprecated)]
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("upstream TLS client setup failed: {err}"),
            )
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            policy: Arc::new(RwLock::new(policy)),
            tls_config: Arc::new(cfg),
        })
    }

    /// Atomically updates the live [`DialPolicy`] enforced on future upstream dials.
    pub fn set_policy(&self, policy: DialPolicy) {
        let mut guard = self
            .policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = policy;
    }

    fn validate_resolved_addrs(&self, host: &str, addrs: &[SocketAddr]) -> Result<(), ScbError> {
        if addrs.is_empty() {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("DNS resolution returned no addresses for '{host}'"),
            ));
        }
        let policy = self
            .policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for addr in addrs {
            policy.check_ip(addr.ip())?;
        }
        Ok(())
    }
}

impl UpstreamDialer for PolicyAwareDialer {
    fn dial_upstream<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            {
                let policy = self
                    .policy
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                policy.check_host(host)?;
            }

            let addrs: Vec<SocketAddr> =
                tokio::time::timeout(DIAL_DNS_TIMEOUT, lookup_host((host, port)))
                    .await
                    .map_err(|_| {
                        ScbError::new(
                            ErrorCode::UpstreamFailed,
                            format!("upstream DNS lookup {host}:{port} timed out"),
                        )
                    })?
                    .map_err(|err| {
                        ScbError::new(
                            ErrorCode::UpstreamFailed,
                            format!("upstream DNS lookup {host}:{port} failed: {err}"),
                        )
                    })?
                    .collect();

            // Validate every returned IP before connecting so a mixed recordset
            // cannot smuggle a loopback or denied address.
            self.validate_resolved_addrs(host, &addrs)?;

            let mut connected_tcp: Option<TcpStream> = None;
            let mut last_err: Option<std::io::Error> = None;
            for raw_addr in &addrs {
                let target = SocketAddr::new(unmap_ip(raw_addr.ip()), port);
                match tokio::time::timeout(DIAL_CONNECT_TIMEOUT, TcpStream::connect(target)).await {
                    Ok(Ok(tcp)) => {
                        connected_tcp = Some(tcp);
                        break;
                    }
                    Ok(Err(err)) => last_err = Some(err),
                    Err(_) => {
                        last_err = Some(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "TCP connect timed out",
                        ));
                    }
                }
            }
            let tcp = connected_tcp.ok_or_else(|| {
                let detail =
                    last_err.map_or_else(|| "no reachable address".to_owned(), |e| e.to_string());
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("upstream TCP connect to {host}:{port} failed: {detail}"),
                )
            })?;

            if !is_tls {
                return Ok(Box::new(tcp) as BoxedAsyncStream);
            }

            let server_name = ServerName::try_from(host.to_owned()).map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("invalid upstream TLS server name '{host}': {err}"),
                )
            })?;
            let connector = TlsConnector::from(self.tls_config.clone());
            let tls = tokio::time::timeout(DIAL_TLS_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| {
                    ScbError::new(
                        ErrorCode::UpstreamFailed,
                        format!("upstream TLS handshake {host}:{port} timed out"),
                    )
                })?
                .map_err(|err| {
                    ScbError::new(
                        ErrorCode::UpstreamFailed,
                        format!("upstream TLS handshake {host}:{port} failed: {err}"),
                    )
                })?;
            Ok(Box::new(tls) as BoxedAsyncStream)
        })
    }
}

const fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn mask_ip(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & v4_mask(prefix_len))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & v6_mask(prefix_len))),
    }
}

const fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

const fn is_service_vip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 198 && (oct[1] & 0xfe) == 18
        }
        IpAddr::V6(_) => false,
    }
}

const fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Reports whether `ip` (after unmapping IPv4-mapped IPv6) falls in a non-public,
/// reserved, loopback, link-local, documentation, transition, or multicast address range.
#[must_use]
pub const fn is_non_public_reserved(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || oct[0] == 0
                || (oct[0] == 100 && (oct[1] & 0xc0) == 64)
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
                // RFC 5737 TEST-NET-1 (192.0.2.0/24)
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
                // RFC 7526 6to4 relay anycast (192.88.99.0/24)
                || (oct[0] == 192 && oct[1] == 88 && oct[2] == 99)
                // RFC 2544 benchmarking / internal service VIPs (198.18.0.0/15)
                || (oct[0] == 198 && (oct[1] & 0xfe) == 18)
                // RFC 5737 TEST-NET-2 (198.51.100.0/24)
                || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
                // RFC 5737 TEST-NET-3 (203.0.113.0/24)
                || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
                || oct[0] >= 240
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let u = v6.to_bits();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unique_local()
                // Link-local fe80::/10
                || (seg[0] & 0xffc0) == 0xfe80
                // Deprecated site-local fec0::/10 (RFC 3879)
                || (seg[0] & 0xffc0) == 0xfec0
                // IPv4-compatible / ::/96
                || (u >> 32) == 0
                // NAT64 well-known 64:ff9b::/96
                || (seg[0] == 0x0064
                    && seg[1] == 0xff9b
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0
                    && seg[5] == 0)
                // NAT64 local-use 64:ff9b:1::/48
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
                // Discard-only 100::/64
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
                // IETF protocol assignments 2001::/23
                || (seg[0] == 0x2001 && (seg[1] & 0xfe00) == 0)
                // Documentation 2001:db8::/32 (RFC 3849)
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
                // 6to4 2002::/16
                || seg[0] == 0x2002
                // Documentation 3fff::/20 (RFC 9637)
                || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parse_contains_and_unmaps_ipv4_mapped() {
        let cidr = IpCidr::parse("10.20.0.0/16").unwrap();
        assert!(cidr.contains("10.20.1.5".parse().unwrap()));
        assert!(cidr.contains("::ffff:10.20.99.1".parse().unwrap()));
        assert!(!cidr.contains("10.21.0.1".parse().unwrap()));

        let mapped_cidr = IpCidr::parse("::ffff:192.168.1.0/120").unwrap();
        assert_eq!(mapped_cidr.addr, "192.168.1.0".parse::<IpAddr>().unwrap());
        assert_eq!(mapped_cidr.prefix_len, 24);
        assert!(mapped_cidr.contains("192.168.1.42".parse().unwrap()));
    }

    #[test]
    fn deny_overrides_allow_and_refuses_loopback_unspecified() {
        let policy = DialPolicy {
            default_allow: false,
            allow_cidrs: vec![IpCidr::parse("0.0.0.0/0").unwrap()],
            deny_cidrs: vec![IpCidr::parse("203.0.113.0/24").unwrap()],
            allow_loopback: false,
            ..DialPolicy::default()
        };

        assert!(policy.check_ip("93.184.216.34".parse().unwrap()).is_ok());
        assert_eq!(
            policy
                .check_ip("203.0.113.7".parse().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::EndpointDenied
        );
        assert_eq!(
            policy
                .check_ip("127.0.0.1".parse().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::EndpointDenied
        );
        assert_eq!(
            policy.check_ip("::1".parse().unwrap()).unwrap_err().code,
            ErrorCode::EndpointDenied
        );
        assert_eq!(
            policy
                .check_ip("0.0.0.0".parse().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::EndpointDenied
        );
        assert_eq!(
            policy
                .check_ip("198.18.0.5".parse().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::EndpointDenied
        );
    }

    #[test]
    fn public_default_refuses_metadata_link_local() {
        let policy = DialPolicy::allow_all_public();
        assert!(policy.check_ip("93.184.216.34".parse().unwrap()).is_ok());
        assert_eq!(
            policy
                .check_ip("169.254.169.254".parse().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::EndpointDenied
        );
        assert_eq!(
            policy
                .check_ip("fe80::1".parse().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::EndpointDenied
        );
    }

    #[test]
    fn link_local_blocked_even_with_allow_loopback_and_rfc1918_and_allowed_hosts() {
        let mut policy = DialPolicy::allow_all_public().with_allowed_hosts(vec![
            "api.example.test".to_owned(),
            "*.sub.example.test".to_owned(),
        ]);
        policy.allow_loopback = true;

        // Loopback works, link-local / ULA / CGNAT / RFC1918 still refused unless in allow_cidrs.
        assert!(policy.check_ip("127.0.0.1".parse().unwrap()).is_ok());
        for blocked in [
            "169.254.169.254",
            "fe80::1",
            "10.0.0.1",
            "100.64.0.1",
            "fd00:ec2::254",
        ] {
            assert_eq!(
                policy.check_ip(blocked.parse().unwrap()).unwrap_err().code,
                ErrorCode::EndpointDenied,
                "expected {blocked} to be denied"
            );
        }

        // allowed_hosts filtering
        assert!(policy.check_host("api.example.test").is_ok());
        assert!(policy.check_host("foo.sub.example.test").is_ok());
        assert_eq!(
            policy.check_host("evil.example.test").unwrap_err().code,
            ErrorCode::EndpointDenied
        );
    }

    #[test]
    fn non_public_reserved_blocks_test_nets_6to4_docs_and_site_local() {
        let policy = DialPolicy::allow_all_public();
        for blocked in [
            "192.0.2.1",
            "198.51.100.42",
            "203.0.113.9",
            "192.88.99.1",
            "198.18.0.1",
            "2001:db8::1",
            "3fff::1",
            "3fff:0fff::1",
            "fec0::1",
            "feff::1",
            "2001:01ff::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_non_public_reserved(ip),
                "expected {blocked} to be non-public reserved"
            );
            assert_eq!(
                policy.check_ip(ip).unwrap_err().code,
                ErrorCode::EndpointDenied,
                "expected {blocked} to be denied by allow_all_public"
            );
        }

        // Adjacent globally routable addresses remain permitted.
        for allowed in ["93.184.216.34", "2606:4700:4700::1111", "3fff:1000::1"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_non_public_reserved(ip),
                "expected {allowed} to be public"
            );
            assert!(policy.check_ip(ip).is_ok());
        }
    }
}
