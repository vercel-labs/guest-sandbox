//! Policy-gated DNS resolver and UDP/TCP `:53` server on `192.168.64.254`.

use crate::egress::{permits_address, ConnectionRegistry, DIAL_TIMEOUT};
use crate::error::{NetError, NetResult};
use crate::network::tap::{GATEWAY_IP, HOST_IP};
use crate::policy::{is_reserved_service_host, PolicyMode, PolicyStore, ServiceStore};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
use hickory_resolver::TokioResolver;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Default TTL in seconds for synthetic local `containers.internal.` and `.internal` service
/// records.
pub const LOCAL_DNS_TTL_SECS: u32 = 60;

/// Maximum DNS message size over TCP `:53` (`RFC 1035 §4.2.2`, 64 KiB - 1).
pub const MAX_DNS_TCP_MSG_BYTES: usize = 65_535;

/// Default maximum UDP DNS payload size without EDNS0 (`512` bytes).
pub const DEFAULT_DNS_UDP_PAYLOAD: usize = 512;

/// Read/write timeout for TCP `:53` DNS connections (`5s`).
pub const DNS_TCP_TIMEOUT: Duration = Duration::from_secs(5);

/// Resolved IP address paired with whether an IPv6 scope zone was present.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LookedUpAddr {
    /// Resolved IP address.
    pub ip: IpAddr,
    /// True when the OS resolver attached a non-zero IPv6 scope zone ID.
    pub has_zone: bool,
}

impl From<IpAddr> for LookedUpAddr {
    fn from(ip: IpAddr) -> Self {
        Self {
            ip,
            has_zone: false,
        }
    }
}

/// Injectable upstream host-DNS lookup abstraction used by [`PolicyResolver`].
pub trait HostLookup: Send + Sync {
    /// Resolves `A`/`AAAA` addresses for `host`.
    fn lookup_ip<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = NetResult<Vec<LookedUpAddr>>> + Send + 'a>>;

    /// Resolves non-address records (`CNAME`, `MX`, `NS`, `SRV`, `TXT`) for `name`.
    fn lookup_records<'a>(
        &'a self,
        name: &'a Name,
        record_type: RecordType,
    ) -> Pin<Box<dyn Future<Output = NetResult<Vec<Record>>> + Send + 'a>>;
}

/// Production [`HostLookup`] backed by `tokio::net::lookup_host` (for `A`/`AAAA`) and
/// `hickory-resolver` system configuration (for `CNAME`/`MX`/`NS`/`SRV`/`TXT`).
#[derive(Debug, Default)]
pub struct SystemHostLookup {
    resolver: OnceLock<Result<TokioResolver, String>>,
}

impl SystemHostLookup {
    /// Creates a new [`SystemHostLookup`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            resolver: OnceLock::new(),
        }
    }

    fn get_resolver(&self) -> NetResult<&TokioResolver> {
        let res = self.resolver.get_or_init(|| {
            TokioResolver::builder_tokio()
                .and_then(hickory_resolver::ResolverBuilder::build)
                .map_err(|err| err.to_string())
        });
        match res {
            Ok(resolver) => Ok(resolver),
            Err(err) => Err(NetError::Backend(format!(
                "DNS resolver init failed: {err}"
            ))),
        }
    }
}

impl HostLookup for SystemHostLookup {
    fn lookup_ip<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = NetResult<Vec<LookedUpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            let trimmed = host.trim_end_matches('.');
            let addrs = tokio::net::lookup_host((trimmed, 0))
                .await
                .map_err(|_| NetError::Backend("DNS resolution failed".to_string()))?;
            let out: Vec<LookedUpAddr> = addrs
                .map(|sa| match sa {
                    SocketAddr::V4(v4) => LookedUpAddr {
                        ip: IpAddr::V4(*v4.ip()),
                        has_zone: false,
                    },
                    SocketAddr::V6(v6) => LookedUpAddr {
                        ip: IpAddr::V6(*v6.ip()),
                        has_zone: v6.scope_id() != 0,
                    },
                })
                .collect();
            if out.is_empty() {
                return Err(NetError::Backend("DNS resolution failed".to_string()));
            }
            Ok(out)
        })
    }

    fn lookup_records<'a>(
        &'a self,
        name: &'a Name,
        record_type: RecordType,
    ) -> Pin<Box<dyn Future<Output = NetResult<Vec<Record>>> + Send + 'a>> {
        Box::pin(async move {
            let resolver = self.get_resolver()?;
            let lookup = resolver
                .lookup(name.clone(), record_type)
                .await
                .map_err(|_| NetError::Backend("DNS resolution failed".to_string()))?;
            Ok(lookup.answers().to_vec())
        })
    }
}

/// Policy-enforcing DNS resolver for guest queries.
#[derive(Clone)]
pub struct PolicyResolver {
    policies: Arc<PolicyStore>,
    services: Option<Arc<ServiceStore>>,
    connections: Arc<ConnectionRegistry>,
    host_lookup: Arc<dyn HostLookup>,
    dial_timeout: Duration,
}

impl std::fmt::Debug for PolicyResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyResolver").finish_non_exhaustive()
    }
}

impl PolicyResolver {
    /// Creates a [`PolicyResolver`] using [`SystemHostLookup`].
    #[must_use]
    pub fn new(
        policies: Arc<PolicyStore>,
        services: Option<Arc<ServiceStore>>,
        connections: Arc<ConnectionRegistry>,
    ) -> Self {
        Self::with_lookup(
            policies,
            services,
            connections,
            Arc::new(SystemHostLookup::new()),
        )
    }

    /// Creates a [`PolicyResolver`] with an explicit [`HostLookup`] implementation.
    #[must_use]
    pub fn with_lookup(
        policies: Arc<PolicyStore>,
        services: Option<Arc<ServiceStore>>,
        connections: Arc<ConnectionRegistry>,
        host_lookup: Arc<dyn HostLookup>,
    ) -> Self {
        Self {
            policies,
            services,
            connections,
            host_lookup,
            dial_timeout: DIAL_TIMEOUT,
        }
    }

    /// Overrides the upstream host-DNS lookup timeout (defaults to [`DIAL_TIMEOUT`]).
    #[must_use]
    pub const fn with_dial_timeout(mut self, dial_timeout: Duration) -> Self {
        self.dial_timeout = dial_timeout;
        self
    }

    /// Resolves `A`/`AAAA` addresses for `host` under active policy, `.internal` service,
    /// `subnets.allow`/`deny`, and `ConnectionRegistry` revision rules.
    pub async fn lookup_ip_addr(&self, host: &str) -> NetResult<Vec<IpAddr>> {
        let current = self.policies.current();
        if current.expired() {
            return Err(NetError::InvalidInput(
                "DNS name is not allowed".to_string(),
            ));
        }

        if is_reserved_service_host(host) {
            let Some(services) = &self.services else {
                return Err(NetError::InvalidInput(
                    "DNS name is not allowed".to_string(),
                ));
            };
            let Some(svc) = services.by_host(host) else {
                return Err(NetError::InvalidInput(
                    "DNS name is not allowed".to_string(),
                ));
            };
            if current.mode != PolicyMode::AllowList {
                return Err(NetError::InvalidInput(
                    "DNS name is not allowed".to_string(),
                ));
            }
            let Some((rule, _)) = current.match_exact_host(&svc.host) else {
                return Err(NetError::InvalidInput(
                    "DNS name is not allowed".to_string(),
                ));
            };
            if rule.rules.is_empty() {
                return Err(NetError::InvalidInput(
                    "DNS name is not allowed".to_string(),
                ));
            }
            for req_rule in &rule.rules {
                if req_rule
                    .forward_url
                    .as_deref()
                    .is_some_and(|u| !u.is_empty())
                {
                    return Err(NetError::InvalidInput(
                        "DNS name is not allowed".to_string(),
                    ));
                }
            }
            return Ok(vec![svc.virtual_ip]);
        }

        // Require hostname authorization BEFORE invoking the host OS recursive DNS
        // resolver so restrictive policies (`deny_all` or `allow_list` with
        // `subnets.allow`) never leak unapproved QNAMEs to external authoritative
        // nameservers. `subnets.allow` authorizes direct IP/CIDR traffic and
        // permits host-authorized names to resolve into those CIDRs, without
        // acting as a wildcard DNS bypass.
        let host_allowed = current.mode == PolicyMode::AllowAll
            || (current.mode == PolicyMode::AllowList && current.match_host(host).is_some());
        if !host_allowed {
            return Err(NetError::InvalidInput(
                "DNS name is not allowed".to_string(),
            ));
        }

        self.connections.revoke_async(current.revision).await;
        let mut dial_ctx = self.connections.dial_context(current.revision);
        let lookup_fut = tokio::time::timeout(self.dial_timeout, self.host_lookup.lookup_ip(host));
        let addresses = tokio::select! {
            biased;
            () = dial_ctx.cancelled() => {
                return Err(NetError::InvalidInput("DNS lookup cancelled".to_string()));
            }
            res = lookup_fut => {
                res.map_err(|_| NetError::Backend("DNS resolution failed".to_string()))??
            }
        };
        if addresses.is_empty() {
            return Err(NetError::Backend("DNS resolution failed".to_string()));
        }

        let mut validated = Vec::with_capacity(addresses.len());
        for entry in addresses {
            if entry.has_zone || !permits_address(&current, entry.ip) {
                return Err(NetError::InvalidInput(
                    "DNS destination is not allowed".to_string(),
                ));
            }
            validated.push(entry.ip);
        }

        if dial_ctx.is_cancelled() {
            return Err(NetError::InvalidInput("DNS lookup cancelled".to_string()));
        }
        Ok(validated)
    }

    /// Resolves non-address record types (`CNAME`, `MX`, `NS`, `SRV`, `TXT`) strictly under
    /// `AllowAll`, refusing any reserved `.internal` or registered service host.
    pub async fn lookup_non_address(
        &self,
        name: &Name,
        host_str: &str,
        record_type: RecordType,
    ) -> NetResult<Vec<Record>> {
        if self.is_reserved_or_registered_service_host(host_str) {
            return Err(NetError::InvalidInput(
                "DNS query type is not allowed".to_string(),
            ));
        }
        let current = self.policies.current();
        if current.mode != PolicyMode::AllowAll {
            return Err(NetError::InvalidInput(
                "DNS query type is not allowed".to_string(),
            ));
        }
        self.connections.revoke_async(current.revision).await;
        let mut dial_ctx = self.connections.dial_context(current.revision);
        let lookup_fut = tokio::time::timeout(
            self.dial_timeout,
            self.host_lookup.lookup_records(name, record_type),
        );
        tokio::select! {
            biased;
            () = dial_ctx.cancelled() => Err(NetError::InvalidInput("DNS lookup cancelled".to_string())),
            res = lookup_fut => {
                let records = res.map_err(|_| NetError::Backend("DNS resolution failed".to_string()))??;
                if dial_ctx.is_cancelled() {
                    return Err(NetError::InvalidInput("DNS lookup cancelled".to_string()));
                }
                Ok(records)
            }
        }
    }

    fn is_reserved_or_registered_service_host(&self, host: &str) -> bool {
        if is_reserved_service_host(host) {
            return true;
        }
        self.services
            .as_ref()
            .is_some_and(|services| services.by_host(host).is_some())
    }
}

/// Policy-aware DNS wire server answering `containers.internal.` and delegating external or
/// `.internal` service queries to [`PolicyResolver`].
#[derive(Clone, Debug)]
pub struct DnsServer {
    resolver: PolicyResolver,
    tcp_timeout: Duration,
}

impl DnsServer {
    /// Creates a [`DnsServer`] backed by `resolver`.
    #[must_use]
    pub const fn new(resolver: PolicyResolver) -> Self {
        Self {
            resolver,
            tcp_timeout: DNS_TCP_TIMEOUT,
        }
    }

    /// Overrides the per-read/write timeout for TCP `:53` DNS streams (defaults to
    /// [`DNS_TCP_TIMEOUT`]).
    #[must_use]
    pub const fn with_tcp_timeout(mut self, tcp_timeout: Duration) -> Self {
        self.tcp_timeout = tcp_timeout;
        self
    }

    /// Returns a reference to the underlying [`PolicyResolver`].
    #[must_use]
    pub const fn resolver(&self) -> &PolicyResolver {
        &self.resolver
    }

    /// Handles one raw DNS wire query for UDP `:53`, enforcing the client's UDP payload limit
    /// (`512` bytes or EDNS0 `OPT` max payload) and setting `TC=1` on truncation.
    pub async fn handle_udp_query(&self, raw_query: &[u8]) -> Option<Vec<u8>> {
        let req = Message::from_bytes(raw_query).ok()?;
        let max_udp_len = req.edns.as_ref().map_or(DEFAULT_DNS_UDP_PAYLOAD, |edns| {
            usize::from(edns.max_payload().max(512))
        });
        let resp = self.build_response(&req).await;
        encode_udp_response(&resp, max_udp_len)
    }

    /// Handles one raw DNS wire query for TCP `:53` without UDP truncation.
    pub async fn handle_tcp_query(&self, raw_query: &[u8]) -> Option<Vec<u8>> {
        let req = Message::from_bytes(raw_query).ok()?;
        let resp = self.build_response(&req).await;
        encode_message(&resp).ok()
    }

    /// Serves one TCP `:53` connection using `RFC 1035 §4.2.2` 2-byte big-endian length-prefixed
    /// framing, `64 KiB` max message cap, and `5s` read/write timeouts.
    pub async fn serve_tcp_stream<S>(&self, mut stream: S) -> NetResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        loop {
            let mut len_buf = [0u8; 2];
            match tokio::time::timeout(self.tcp_timeout, stream.read_exact(&mut len_buf)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(());
                }
                Ok(Err(err)) => {
                    return Err(NetError::Backend(format!("DNS TCP length read: {err}")));
                }
                Err(_) => return Err(NetError::Backend("DNS TCP read timed out".to_string())),
            }

            let msg_len = usize::from(u16::from_be_bytes(len_buf));
            if msg_len == 0 || msg_len > MAX_DNS_TCP_MSG_BYTES {
                return Err(NetError::InvalidInput(
                    "DNS TCP message length invalid".to_string(),
                ));
            }
            let mut query_buf = vec![0u8; msg_len];
            tokio::time::timeout(self.tcp_timeout, stream.read_exact(&mut query_buf))
                .await
                .map_err(|_| NetError::Backend("DNS TCP read timed out".to_string()))?
                .map_err(|err| NetError::Backend(format!("DNS TCP payload read: {err}")))?;

            let Some(reply_bytes) = self.handle_tcp_query(&query_buf).await else {
                return Err(NetError::InvalidInput(
                    "malformed DNS TCP query".to_string(),
                ));
            };
            if reply_bytes.len() > MAX_DNS_TCP_MSG_BYTES {
                return Err(NetError::Backend(
                    "DNS TCP reply exceeds maximum message size".to_string(),
                ));
            }
            let reply_len = u16::try_from(reply_bytes.len())
                .map_err(|_| NetError::Backend("DNS TCP reply too large".to_string()))?;

            let mut framed = Vec::with_capacity(2 + reply_bytes.len());
            framed.extend_from_slice(&reply_len.to_be_bytes());
            framed.extend_from_slice(&reply_bytes);

            tokio::time::timeout(self.tcp_timeout, async {
                stream.write_all(&framed).await?;
                stream.flush().await
            })
            .await
            .map_err(|_| NetError::Backend("DNS TCP write timed out".to_string()))?
            .map_err(|err| NetError::Backend(format!("DNS TCP write: {err}")))?;
        }
    }

    async fn build_response(&self, req: &Message) -> Message {
        let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
        resp.metadata.recursion_desired = req.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.metadata.authoritative = false;

        if req.edns.is_some() {
            let mut edns = Edns::new();
            edns.set_max_payload(4096);
            resp.set_edns(edns);
        }

        if req.metadata.op_code != OpCode::Query || req.queries.is_empty() {
            resp.metadata.response_code = ResponseCode::NotImp;
            return resp;
        }

        let query = req.queries[0].clone();
        resp.add_query(query.clone());

        if query.query_class() != DNSClass::IN {
            resp.metadata.response_code = ResponseCode::Refused;
            return resp;
        }

        let qname_raw = query.name().to_ascii();
        let qname_norm = qname_raw.trim_end_matches('.').to_ascii_lowercase();
        let qtype = query.query_type();

        if self.answer_local_zone(&mut resp, &query, &qname_norm, qtype) {
            return resp;
        }

        match qtype {
            RecordType::A | RecordType::AAAA => {
                self.answer_address_query(&mut resp, &query, &qname_norm, qtype)
                    .await;
            }
            RecordType::CNAME
            | RecordType::MX
            | RecordType::NS
            | RecordType::SRV
            | RecordType::TXT => {
                self.answer_non_address_query(&mut resp, &query, &qname_norm, qtype)
                    .await;
            }
            _ => {
                resp.metadata.response_code = ResponseCode::NXDomain;
            }
        }

        resp
    }

    fn answer_local_zone(
        &self,
        resp: &mut Message,
        query: &Query,
        qname_norm: &str,
        qtype: RecordType,
    ) -> bool {
        let _ = self;
        if let Some(local_ip) = match qname_norm {
            "gateway.containers.internal" => Some(GATEWAY_IP),
            "host.containers.internal" => Some(HOST_IP),
            _ => None,
        } {
            resp.metadata.authoritative = true;
            resp.metadata.response_code = ResponseCode::NoError;
            if qtype == RecordType::A {
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    LOCAL_DNS_TTL_SECS,
                    RData::A(A(local_ip)),
                ));
            }
            return true;
        }
        if qname_norm == "containers.internal" || qname_norm.ends_with(".containers.internal") {
            resp.metadata.authoritative = true;
            resp.metadata.response_code = ResponseCode::NXDomain;
            return true;
        }
        false
    }

    async fn answer_address_query(
        &self,
        resp: &mut Message,
        query: &Query,
        qname_norm: &str,
        qtype: RecordType,
    ) {
        match self.resolver.lookup_ip_addr(qname_norm).await {
            Ok(ips) => {
                resp.metadata.response_code = ResponseCode::NoError;
                for ip in ips {
                    match (qtype, ip) {
                        (RecordType::A, IpAddr::V4(v4)) => {
                            resp.add_answer(Record::from_rdata(
                                query.name().clone(),
                                LOCAL_DNS_TTL_SECS,
                                RData::A(A(v4)),
                            ));
                        }
                        (RecordType::AAAA, IpAddr::V6(v6)) => {
                            resp.add_answer(Record::from_rdata(
                                query.name().clone(),
                                LOCAL_DNS_TTL_SECS,
                                RData::AAAA(AAAA(v6)),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            Err(_) => {
                resp.metadata.response_code = ResponseCode::NXDomain;
            }
        }
    }

    async fn answer_non_address_query(
        &self,
        resp: &mut Message,
        query: &Query,
        qname_norm: &str,
        qtype: RecordType,
    ) {
        match self
            .resolver
            .lookup_non_address(query.name(), qname_norm, qtype)
            .await
        {
            Ok(records) => {
                resp.metadata.response_code = ResponseCode::NoError;
                for mut rec in records {
                    rec.name = query.name().clone();
                    resp.add_answer(rec);
                }
            }
            Err(_) => {
                resp.metadata.response_code = ResponseCode::NXDomain;
            }
        }
    }
}

/// Builds a DNS wire query for `(tx_id, name, qtype)` (helper for tests/diagnostics).
pub fn build_query_bytes(tx_id: u16, name: &str, qtype: RecordType) -> NetResult<Vec<u8>> {
    let parsed_name = Name::from_ascii(name)
        .map_err(|err| NetError::InvalidInput(format!("invalid DNS name {name:?}: {err}")))?;
    let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(parsed_name, qtype));
    encode_message(&msg)
}

fn encode_message(msg: &Message) -> NetResult<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut buf);
    msg.emit(&mut encoder)
        .map_err(|err| NetError::Backend(format!("encode DNS message: {err}")))?;
    Ok(buf)
}

fn encode_udp_response(resp: &Message, max_udp_len: usize) -> Option<Vec<u8>> {
    let encoded = encode_message(resp).ok()?;
    if encoded.len() <= max_udp_len {
        return Some(encoded);
    }
    let truncated = resp.truncate();
    let mut trunc_bytes = encode_message(&truncated).ok()?;
    if trunc_bytes.len() > max_udp_len {
        trunc_bytes.truncate(max_udp_len);
    }
    Some(trunc_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{HostRule, PathMatch, PolicySnapshot, RequestRule, ServiceSpec};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockLookup {
        calls: AtomicUsize,
        addrs: Vec<LookedUpAddr>,
    }

    impl HostLookup for MockLookup {
        fn lookup_ip<'a>(
            &'a self,
            _host: &'a str,
        ) -> Pin<Box<dyn Future<Output = NetResult<Vec<LookedUpAddr>>> + Send + 'a>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let out = self.addrs.clone();
            Box::pin(async move { Ok(out) })
        }

        fn lookup_records<'a>(
            &'a self,
            _name: &'a Name,
            _record_type: RecordType,
        ) -> Pin<Box<dyn Future<Output = NetResult<Vec<Record>>> + Send + 'a>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(Vec::new()) })
        }
    }

    #[tokio::test]
    async fn local_zone_and_service_aaaa_noerror_and_udp_tc_and_tcp_framing() {
        let policies = Arc::new(PolicyStore::new());
        let services = Arc::new(ServiceStore::new());
        let conns = Arc::new(ConnectionRegistry::new());
        let mock = Arc::new(MockLookup {
            calls: AtomicUsize::new(0),
            addrs: vec![
                LookedUpAddr::from("93.184.216.34".parse::<IpAddr>().unwrap()),
                LookedUpAddr::from("93.184.216.35".parse::<IpAddr>().unwrap()),
            ],
        });
        let resolver = PolicyResolver::with_lookup(
            Arc::clone(&policies),
            Some(Arc::clone(&services)),
            Arc::clone(&conns),
            mock.clone(),
        );
        let server = DnsServer::new(resolver);

        // 1. containers.internal. A and AAAA under default DenyAll (0 host lookups).
        let gw_a = build_query_bytes(1, "gateway.containers.internal.", RecordType::A).unwrap();
        let gw_a_resp =
            Message::from_bytes(&server.handle_udp_query(&gw_a).await.unwrap()).unwrap();
        assert_eq!(gw_a_resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(gw_a_resp.answers.len(), 1);

        let host_aaaa =
            build_query_bytes(2, "host.containers.internal.", RecordType::AAAA).unwrap();
        let host_aaaa_resp =
            Message::from_bytes(&server.handle_udp_query(&host_aaaa).await.unwrap()).unwrap();
        assert_eq!(host_aaaa_resp.metadata.response_code, ResponseCode::NoError);
        assert!(host_aaaa_resp.answers.is_empty());
        assert_eq!(mock.calls.load(Ordering::SeqCst), 0);

        // 2. Registered .internal service AAAA -> NOERROR 0 answers when exact AllowList rule active.
        services
            .apply(&[ServiceSpec {
                host: "board.example.internal".to_string(),
                loopback_port: 41000,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            }])
            .unwrap();
        policies
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "board.example.internal".to_string(),
                    rules: vec![RequestRule::new(
                        Some(crate::policy::MatchCondition {
                            methods: Vec::new(),
                            path: Some(PathMatch::prefix("/api")),
                            query_string: Vec::new(),
                            headers: std::collections::BTreeMap::new(),
                        }),
                        Vec::new(),
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            })
            .unwrap();

        let svc_aaaa = build_query_bytes(3, "board.example.internal.", RecordType::AAAA).unwrap();
        let svc_aaaa_resp =
            Message::from_bytes(&server.handle_udp_query(&svc_aaaa).await.unwrap()).unwrap();
        assert_eq!(svc_aaaa_resp.metadata.response_code, ResponseCode::NoError);
        assert!(svc_aaaa_resp.answers.is_empty());
        assert_eq!(mock.calls.load(Ordering::SeqCst), 0);

        // 3. TCP :53 framing over fragmented DuplexStream.
        let (mut client, server_stream) = tokio::io::duplex(4096);
        let srv = server.clone();
        let task = tokio::spawn(async move { srv.serve_tcp_stream(server_stream).await });
        let q = build_query_bytes(42, "gateway.containers.internal.", RecordType::A).unwrap();
        let len_bytes = u16::try_from(q.len()).unwrap().to_be_bytes();
        client.write_all(&len_bytes[..1]).await.unwrap();
        client.write_all(&len_bytes[1..]).await.unwrap();
        client.write_all(&q[..5]).await.unwrap();
        client.write_all(&q[5..]).await.unwrap();
        client.flush().await.unwrap();

        let mut rlen = [0u8; 2];
        client.read_exact(&mut rlen).await.unwrap();
        let mut rbuf = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
        client.read_exact(&mut rbuf).await.unwrap();
        let tcp_resp = Message::from_bytes(&rbuf).unwrap();
        assert_eq!(tcp_resp.metadata.id, 42);
        assert_eq!(tcp_resp.answers.len(), 1);
        drop(client);
        task.await.unwrap().unwrap();

        // 4. UDP TC=1 truncation when payload exceeds 512 bytes.
        let mut big_msg = Message::response(99, OpCode::Query);
        big_msg.metadata.response_code = ResponseCode::NoError;
        let qname = Name::from_ascii("big.example.com.").unwrap();
        big_msg.add_query(Query::query(qname.clone(), RecordType::A));
        for octet in 1..=40u8 {
            big_msg.add_answer(Record::from_rdata(
                qname.clone(),
                60,
                RData::A(A(std::net::Ipv4Addr::new(93, 184, 216, octet))),
            ));
        }
        let trunc = encode_udp_response(&big_msg, DEFAULT_DNS_UDP_PAYLOAD).unwrap();
        assert!(trunc.len() <= DEFAULT_DNS_UDP_PAYLOAD);
        let parsed_trunc = Message::from_bytes(&trunc).unwrap();
        assert!(parsed_trunc.metadata.truncation);
    }
}
