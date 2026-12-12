//! Outbound address validation, DNS-rebinding guards, and `ScbProxy` upstream dialer.

use crate::egress::connections::{ConnectionRegistry, DialContext};
use crate::egress::{DIAL_TIMEOUT, UPSTREAM_HANDSHAKE_TIMEOUT};
use crate::error::{NetError, NetResult};
use crate::policy::{
    is_reserved_service_host, is_service_vip, unmap_ip, PolicyMode, PolicySnapshot, PolicyStore,
};
use guest_sandbox_scb::proxy::BoxedAsyncStream;
use guest_sandbox_scb::{is_non_public_reserved, DialPolicy, ErrorCode, ScbError, UpstreamDialer};
use rustls::pki_types::ServerName;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;

/// Reports whether `addr` is a globally routable public IP address, excluding private,
/// local, metadata, transition, multicast, broadcast, and reserved ranges.
#[must_use]
pub const fn public_address(addr: IpAddr) -> bool {
    !is_non_public_reserved(addr)
}

const fn is_v6_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

/// Reports whether `snapshot` permits dialing or routing to `addr`.
///
/// Loopback, unspecified, reserved service VIPs (`198.18.0.0/15` / `198.19.254.0/24`),
/// expired snapshots, and `subnets.deny` matches are always refused. Non-public addresses
/// require an explicit `subnets.allow` entry.
#[must_use]
pub fn permits_address(snapshot: &PolicySnapshot, addr: IpAddr) -> bool {
    let addr = unmap_ip(addr);
    if snapshot.expired()
        || addr.is_loopback()
        || addr.is_unspecified()
        || is_service_vip(addr)
        || snapshot.subnets.denies(addr)
    {
        return false;
    }
    public_address(addr) || snapshot.subnets.allows(addr)
}

/// Validates a resolved outbound IP against `snapshot` and an optional `admitted` subnet IP.
pub fn check_outbound_address(
    snapshot: &PolicySnapshot,
    admitted: Option<IpAddr>,
    addr: IpAddr,
) -> NetResult<()> {
    let addr = unmap_ip(addr);
    if snapshot.subnets.denies(addr) || is_service_vip(addr) || !permits_address(snapshot, addr) {
        return Err(NetError::InvalidInput(
            "egress: outbound address refused by policy".to_string(),
        ));
    }
    if let Some(admitted_ip) = admitted {
        if unmap_ip(admitted_ip) != addr || !snapshot.subnets.allows(addr) {
            return Err(NetError::InvalidInput(
                "egress: outbound address refused by policy".to_string(),
            ));
        }
    }
    Ok(())
}

/// Loads the host operating system's native root CA certificates into a [`rustls::RootCertStore`].
#[must_use]
pub fn load_native_root_certs() -> rustls::RootCertStore {
    let mut store = rustls::RootCertStore::empty();
    let result = rustls_native_certs::load_native_certs();
    for cert in result.certs {
        let _ = store.add(cert);
    }
    store
}

/// Builds a `rustls::ClientConfig` trusting `roots` with `http/1.1` ALPN and `ring`.
pub fn build_upstream_tls_config(
    roots: rustls::RootCertStore,
) -> NetResult<Arc<rustls::ClientConfig>> {
    #[allow(deprecated)]
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| NetError::Backend(format!("upstream TLS setup failed: {err}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Pure-Rust [`UpstreamDialer`] shared between `EgressProxy` and in-process `ScbProxy`.
///
/// Resolves DNS once under [`ConnectionRegistry::dial_context`], validates every returned IP
/// against both [`DialPolicy::check_ip`] and [`check_outbound_address`], connects directly to
/// the validated [`SocketAddr`] (preventing DNS rebinding), and verifies upstream TLS against
/// the original hostname using `rustls`.
#[derive(Clone)]
pub struct NetUpstreamDialer {
    policies: Arc<PolicyStore>,
    connections: Arc<ConnectionRegistry>,
    dial_policy: DialPolicy,
    tls_config: Arc<rustls::ClientConfig>,
    dial_timeout: Duration,
    handshake_timeout: Duration,
}

impl std::fmt::Debug for NetUpstreamDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetUpstreamDialer")
            .field("dial_timeout", &self.dial_timeout)
            .field("handshake_timeout", &self.handshake_timeout)
            .finish_non_exhaustive()
    }
}

impl NetUpstreamDialer {
    /// Creates a new [`NetUpstreamDialer`] using the system native root CA store.
    pub fn with_native_roots(
        policies: Arc<PolicyStore>,
        connections: Arc<ConnectionRegistry>,
    ) -> NetResult<Self> {
        Self::with_roots(policies, connections, load_native_root_certs())
    }

    /// Creates a new [`NetUpstreamDialer`] trusting `roots`.
    pub fn with_roots(
        policies: Arc<PolicyStore>,
        connections: Arc<ConnectionRegistry>,
        roots: rustls::RootCertStore,
    ) -> NetResult<Self> {
        let tls_config = build_upstream_tls_config(roots)?;
        Ok(Self {
            policies,
            connections,
            dial_policy: DialPolicy::allow_all_public(),
            tls_config,
            dial_timeout: DIAL_TIMEOUT,
            handshake_timeout: UPSTREAM_HANDSHAKE_TIMEOUT,
        })
    }

    /// Updates the TCP dial/DNS and upstream TLS handshake timeouts.
    pub fn set_timeouts(&mut self, dial_timeout: Duration, handshake_timeout: Duration) {
        self.dial_timeout = dial_timeout;
        self.handshake_timeout = handshake_timeout;
    }

    /// Returns a copy with explicit TCP dial/DNS and upstream TLS handshake timeouts.
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        dial_timeout: Duration,
        handshake_timeout: Duration,
    ) -> Self {
        self.dial_timeout = dial_timeout;
        self.handshake_timeout = handshake_timeout;
        self
    }

    /// Resolves and validates all target [`SocketAddr`]s for `host:port` under `revision` and
    /// optional `admitted` IP, cancelling immediately if `dial_ctx` is revoked.
    pub async fn resolve_validated_addrs(
        &self,
        revision: u64,
        host: &str,
        port: u16,
        admitted: Option<IpAddr>,
        dial_ctx: &mut DialContext,
    ) -> Result<Vec<SocketAddr>, ScbError> {
        if dial_ctx.is_cancelled() {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "upstream dial cancelled by policy revision change",
            ));
        }
        let snapshot = self.policies.current();
        if snapshot.expired() || snapshot.revision != revision {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "policy revision expired or changed before upstream dial",
            ));
        }

        if snapshot.mode == PolicyMode::DenyAll && admitted.is_none() {
            let allowed_ip = host
                .parse::<IpAddr>()
                .ok()
                .map(unmap_ip)
                .is_some_and(|ip| snapshot.subnets.allows(ip));
            if !allowed_ip {
                return Err(ScbError::new(
                    ErrorCode::EndpointDenied,
                    "outbound dial denied by deny_all policy",
                ));
            }
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            self.validate_ip(&snapshot, admitted, ip)?;
            return Ok(vec![SocketAddr::new(unmap_ip(ip), port)]);
        }

        if is_reserved_service_host(host) {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "reserved .internal host refused by outbound policy",
            ));
        }

        let lookup_fut = tokio::time::timeout(self.dial_timeout, lookup_host((host, port)));
        let resolved: Vec<SocketAddr> = tokio::select! {
            biased;
            () = dial_ctx.cancelled() => {
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    "upstream DNS lookup cancelled by policy revision change",
                ));
            }
            res = lookup_fut => {
                let iter = res
                    .map_err(|_| ScbError::new(ErrorCode::UpstreamFailed, "upstream DNS lookup timed out"))?
                    .map_err(|_| ScbError::new(ErrorCode::UpstreamFailed, "upstream DNS lookup failed"))?;
                iter.collect()
            }
        };

        if resolved.is_empty() {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "upstream DNS lookup returned no addresses",
            ));
        }

        // Re-read current snapshot after DNS resolution and validate EVERY IP.
        let post_snapshot = self.policies.current();
        if post_snapshot.expired() || post_snapshot.revision != revision {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                "policy revision expired or changed during DNS resolution",
            ));
        }
        let mut validated = Vec::with_capacity(resolved.len());
        for addr in &resolved {
            self.validate_ip(&post_snapshot, admitted, addr.ip())?;
            validated.push(SocketAddr::new(unmap_ip(addr.ip()), port));
        }

        Ok(validated)
    }

    /// Resolves and validates the first target [`SocketAddr`] for `host:port` under `revision` and
    /// optional `admitted` IP, cancelling immediately if `dial_ctx` is revoked.
    pub async fn resolve_validated_addr(
        &self,
        revision: u64,
        host: &str,
        port: u16,
        admitted: Option<IpAddr>,
        dial_ctx: &mut DialContext,
    ) -> Result<SocketAddr, ScbError> {
        let addrs = self
            .resolve_validated_addrs(revision, host, port, admitted, dial_ctx)
            .await?;
        addrs.into_iter().next().ok_or_else(|| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                "upstream DNS lookup returned no addresses",
            )
        })
    }

    /// Validates a single resolved IP against both [`DialPolicy::check_ip`] (unless explicitly
    /// subnet-allowed by `NetworkPolicy`) and [`check_outbound_address`].
    fn validate_ip(
        &self,
        snapshot: &PolicySnapshot,
        admitted: Option<IpAddr>,
        raw_ip: IpAddr,
    ) -> Result<(), ScbError> {
        let ip = unmap_ip(raw_ip);
        check_outbound_address(snapshot, admitted, ip)
            .map_err(|err| ScbError::new(ErrorCode::EndpointDenied, err.to_string()))?;
        // Note: `DialPolicy::allow_all_public()` rejects RFC1918/private IPs unless allowed;
        // if `NetworkPolicy.subnets.allow` explicitly permits a private CIDR (not loopback/link-local
        // unless allowed), honor `NetworkPolicy`'s `check_outbound_address`, while still letting
        // `DialPolicy` enforce reserved/loopback/unspecified/198.18.0.0/15/link-local invariants.
        if !snapshot.subnets.allows(ip) {
            self.dial_policy.check_ip(ip)?;
        }
        Ok(())
    }

    /// Returns the underlying `rustls::ClientConfig`.
    #[must_use]
    pub const fn tls_config(&self) -> &Arc<rustls::ClientConfig> {
        &self.tls_config
    }

    /// Dials an upstream stream (TCP or TLS) returning [`BoxedAsyncStream`], bound to `revision`.
    pub async fn dial_stream_for_revision(
        &self,
        revision: u64,
        host: &str,
        port: u16,
        admitted: Option<IpAddr>,
        is_tls: bool,
    ) -> Result<BoxedAsyncStream, ScbError> {
        let mut dial_ctx = self.connections.dial_context(revision);
        let targets = self
            .resolve_validated_addrs(revision, host, port, admitted, &mut dial_ctx)
            .await?;

        let tcp = connect_first_reachable(&targets, self.dial_timeout, &mut dial_ctx).await?;

        if !is_tls {
            return Ok(Box::new(tcp) as BoxedAsyncStream);
        }

        let server_name = ServerName::try_from(host.to_owned()).map_err(|_| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                "invalid upstream TLS server name",
            )
        })?;
        let connector = TlsConnector::from(self.tls_config.clone());
        let tls_fut =
            tokio::time::timeout(self.handshake_timeout, connector.connect(server_name, tcp));
        let tls = tokio::select! {
            biased;
            () = dial_ctx.cancelled() => {
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    "upstream TLS handshake cancelled by policy revision change",
                ));
            }
            res = tls_fut => {
                res.map_err(|_| ScbError::new(ErrorCode::UpstreamFailed, "upstream TLS handshake timed out"))?
                    .map_err(|_| ScbError::new(ErrorCode::UpstreamFailed, "upstream TLS handshake failed"))?
            }
        };

        Ok(Box::new(tls) as BoxedAsyncStream)
    }
}

impl UpstreamDialer for NetUpstreamDialer {
    fn dial_upstream<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            let snapshot = self.policies.current();
            if snapshot.expired() {
                return Err(ScbError::new(
                    ErrorCode::EndpointDenied,
                    "policy lease expired before upstream dial",
                ));
            }
            match snapshot.mode {
                PolicyMode::AllowAll => {}
                PolicyMode::DenyAll => {
                    let allowed_ip = host
                        .parse::<IpAddr>()
                        .ok()
                        .map(unmap_ip)
                        .is_some_and(|ip| snapshot.subnets.allows(ip));
                    if !allowed_ip {
                        return Err(ScbError::new(
                            ErrorCode::EndpointDenied,
                            "outbound dial denied by deny_all policy",
                        ));
                    }
                }
                PolicyMode::AllowList => {
                    let allowed_host = snapshot.match_host(host).is_some();
                    let allowed_ip = host
                        .parse::<IpAddr>()
                        .ok()
                        .map(unmap_ip)
                        .is_some_and(|ip| snapshot.subnets.allows(ip));
                    if !allowed_host && !allowed_ip {
                        return Err(ScbError::new(
                            ErrorCode::EndpointDenied,
                            "outbound host denied by allow_list policy",
                        ));
                    }
                }
            }
            self.dial_stream_for_revision(snapshot.revision, host, port, None, is_tls)
                .await
        })
    }
}

/// Checks whether `addr` is IPv4 `255.255.255.255` or link-local (`169.254.0.0/16` / `fe80::/10`).
#[must_use]
pub fn is_link_local_or_broadcast(addr: IpAddr) -> bool {
    let addr = unmap_ip(addr);
    match addr {
        IpAddr::V4(v4) => v4 == Ipv4Addr::BROADCAST || v4.is_link_local(),
        IpAddr::V6(v6) => is_v6_link_local(v6),
    }
}

async fn connect_first_reachable(
    targets: &[SocketAddr],
    dial_timeout: Duration,
    dial_ctx: &mut DialContext,
) -> Result<TcpStream, ScbError> {
    let mut timed_out = false;
    for &target in targets {
        let connect_fut = tokio::time::timeout(dial_timeout, TcpStream::connect(target));
        tokio::select! {
            biased;
            () = dial_ctx.cancelled() => {
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    "upstream TCP dial cancelled by policy revision change",
                ));
            }
            res = connect_fut => match res {
                Ok(Ok(tcp)) => return Ok(tcp),
                Ok(Err(_)) => {}
                Err(_) => timed_out = true,
            },
        }
    }
    if timed_out {
        Err(ScbError::new(
            ErrorCode::UpstreamFailed,
            "upstream TCP dial timed out",
        ))
    } else {
        Err(ScbError::new(
            ErrorCode::UpstreamFailed,
            "upstream TCP dial failed",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{PolicyMode, SubnetSet};

    #[test]
    fn public_and_outbound_address_checks() {
        let restrictive = PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            subnets: SubnetSet::from_strings(&["10.0.0.0/8".into()], &["10.1.0.0/16".into()])
                .unwrap(),
            ..PolicySnapshot::default()
        };
        assert!(permits_address(
            &restrictive,
            "93.184.216.34".parse().unwrap()
        ));
        assert!(permits_address(&restrictive, "10.2.3.4".parse().unwrap()));
        assert!(!permits_address(&restrictive, "10.1.2.3".parse().unwrap()));
        assert!(!permits_address(&restrictive, "127.0.0.1".parse().unwrap()));
        assert!(!permits_address(
            &restrictive,
            "198.19.254.1".parse().unwrap()
        ));
        assert!(!permits_address(
            &restrictive,
            "::ffff:10.1.2.3".parse().unwrap()
        ));
        assert!(check_outbound_address(
            &restrictive,
            Some("10.2.3.4".parse().unwrap()),
            "10.2.3.4".parse().unwrap()
        )
        .is_ok());
        assert!(check_outbound_address(
            &restrictive,
            Some("10.2.3.4".parse().unwrap()),
            "10.3.3.4".parse().unwrap()
        )
        .is_err());
    }

    #[tokio::test]
    async fn net_upstream_dialer_enforces_deny_all_and_allowlist_match_host() {
        let policies = Arc::new(PolicyStore::new());
        let conns = Arc::new(ConnectionRegistry::new());
        let dialer =
            NetUpstreamDialer::with_native_roots(Arc::clone(&policies), Arc::clone(&conns))
                .unwrap();

        // Default PolicyMode::DenyAll rejects dial_upstream even before DNS.
        let err = dialer
            .dial_upstream("api.example.com", 443, false)
            .await
            .err()
            .expect("DenyAll must block dial_upstream");
        assert_eq!(err.code, ErrorCode::EndpointDenied);

        // AllowList permits only hosts matched by snapshot.match_host.
        policies
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                expires_at_unix_ms: u64::MAX / 2,
                rules: vec![crate::policy::HostRule {
                    host: "api.example.com".to_string(),
                    rules: Vec::new(),
                }],
                ..PolicySnapshot::default()
            })
            .unwrap();
        let err = dialer
            .dial_upstream("other.example.com", 443, false)
            .await
            .err()
            .expect("non-allowlisted host must be denied");
        assert_eq!(err.code, ErrorCode::EndpointDenied);
    }

    #[test]
    fn public_address_rejects_site_local_and_test_nets() {
        for addr in [
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "192.88.99.1",
            "2001:db8::1",
            "3fff::1",
            "fec0::1",
        ] {
            assert!(
                !public_address(addr.parse().unwrap()),
                "expected {addr} to be non-public"
            );
        }
        assert!(public_address("93.184.216.34".parse().unwrap()));
    }

    #[tokio::test]
    async fn connect_first_reachable_falls_back_past_unreachable_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = listener.local_addr().unwrap();

        // Find an immediately-closed ephemeral port on loopback to put ahead of `live_addr`.
        let closed_addr = {
            let tmp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tmp.local_addr().unwrap()
        };

        let conns = ConnectionRegistry::new();
        let mut dial_ctx = conns.dial_context(0);
        let stream = connect_first_reachable(
            &[closed_addr, live_addr],
            Duration::from_secs(2),
            &mut dial_ctx,
        )
        .await
        .expect("should fall back to second reachable address");
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
    }
}
